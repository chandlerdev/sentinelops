package com.sentinelops.recon;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.microsoft.playwright.*;
import com.microsoft.playwright.options.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;

/**
 * Entry point for the "Guided Business Flow" runner, run INSIDE the same ephemeral recon-runner Docker
 * container the read-only recon crawl uses (dispatched by {@link ReconRunnerMain} on a leading "flow"
 * argument — see its {@code main}). Logs in exactly like the recon crawl ({@link LoginSupport}), then
 * replays a SHORT, tester-authored sequence of UI steps (click/fill/waitForURL) against the live page —
 * the ONE place in this whole codebase allowed to click buttons or submit a non-login form, and it does
 * ONLY the steps the recipe lists, nothing auto-discovered. Captures every API-looking request/response
 * from the login call through the last step (bounded, truncated bodies — see {@link #MAX_BODY_CHARS}), so
 * the backend can extract an order id and scan for leaked data. Never follows a navigation off the
 * target's own allowed origin, and never stores a raw secret value — the captured bodies here are a
 * transient, per-run convenience for the backend's own redacting leak scanner, not a place anything is
 * meant to stay forever.
 */
public final class FlowRunnerMain {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int MAX_BODY_CHARS = 20_000;
    private static final Set<String> KNOWN_ACTIONS = Set.of("click", "fill", "waitForURL");

    public static void main(String[] args) {
        if (args.length < 2) {
            System.err.println("Usage: FlowRunnerMain <config.json> <outputDir>");
            System.exit(2);
        }
        Path configPath = Path.of(args[0]);
        Path outDir = Path.of(args[1]);
        FlowConfig config;
        try {
            config = FlowConfig.read(configPath);
        } catch (Exception ex) {
            System.err.println("Could not read config: " + ex.getMessage());
            System.exit(2);
            return;
        }

        FlowResult result = new FlowResult();
        try (Playwright playwright = Playwright.create()) {
            Browser browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setHeadless(true));
            try {
                new FlowRunnerMain(config, result, outDir).run(browser);
            } finally {
                browser.close();
            }
        } catch (Exception ex) {
            result.errors.add("Fatal browser error: " + ex.getClass().getSimpleName() + ": " + brief(ex.getMessage()));
        }

        try {
            writeResult(outDir, result);
        } catch (IOException ex) {
            System.err.println("Could not write result: " + ex.getMessage());
            System.exit(1);
        }
        System.exit(0); // success even with partial errors recorded inside the JSON
    }

    private final FlowConfig config;
    private final FlowResult result;
    private final Path outDir;
    private final LiveScreenshot liveScreenshot;
    private volatile int currentStepIndex = -1; // -1 = login/initial navigation, not yet in a recipe step

    private FlowRunnerMain(FlowConfig config, FlowResult result, Path outDir) {
        this.config = config;
        this.result = result;
        this.outDir = outDir;
        this.liveScreenshot = new LiveScreenshot(outDir);
    }

    private void run(Browser browser) {
        BrowserContext context = browser.newContext();
        Page page = context.newPage();
        hookCapture(page);

        writeProgress(0, config.steps.size(), "Logging in");
        if (config.identity != null) {
            LoginSupport.LoginOutcome outcome = LoginSupport.attemptLogin(context, config.identity);
            CapturedExchange loginEx = new CapturedExchange();
            loginEx.stepIndex = -1;
            loginEx.method = "POST";
            loginEx.url = config.identity.loginUrl;
            loginEx.status = outcome.httpStatus;
            loginEx.contentType = "application/json";
            loginEx.body = outcome.responseBodyTruncated;
            result.capturedExchanges.add(loginEx);
            if (!outcome.success) {
                result.errors.add((outcome.error != null ? outcome.error : "Login failed") + "; the flow cannot continue.");
                context.close();
                return;
            }
        }

        try {
            page.navigate(config.baseUrl, new Page.NavigateOptions().setTimeout(20000));
            page.waitForLoadState(LoadState.DOMCONTENTLOADED, new Page.WaitForLoadStateOptions().setTimeout(15000));
        } catch (Exception ex) {
            result.errors.add("Could not load " + config.baseUrl + ": " + brief(ex.getMessage()));
        }
        liveScreenshot.capture(page); // observational only - see LiveScreenshot's class-level notes

        Instant deadline = Instant.now().plusSeconds(Math.max(30, config.timeoutSeconds));
        int executed = 0;
        for (int i = 0; i < config.steps.size(); i++) {
            if (Instant.now().isAfter(deadline)) {
                result.errors.add("Timed out before step " + (i + 1) + ".");
                break;
            }
            if (!OriginAllowlist.isAllowedOrigin(safe(page::url), config.allowedOrigins)) {
                result.errors.add("Navigated off the target's allowed origin before step " + (i + 1) + "; stopping.");
                break;
            }
            FlowStep step = config.steps.get(i);
            currentStepIndex = i;
            String desc = describe(i, step);
            try {
                switch (step.action) {
                    case "click" -> page.click(step.selector, new Page.ClickOptions().setTimeout(15000));
                    case "fill" -> page.fill(step.selector, step.value == null ? "" : step.value,
                            new Page.FillOptions().setTimeout(15000));
                    case "waitForURL" -> page.waitForURL(step.pattern, new Page.WaitForURLOptions().setTimeout(20000));
                    default -> throw new IllegalStateException("Unknown step action \"" + step.action + "\"");
                }
                executed++;
                liveScreenshot.capture(page); // observational only - see LiveScreenshot's class-level notes
                writeProgress(i + 1, config.steps.size(), desc);
            } catch (Exception ex) {
                // Never log the step's "value" (e.g. a test-card number) - only its action/selector/pattern.
                result.errors.add("Step " + (i + 1) + " (" + desc + ") failed: " + brief(ex.getMessage()));
                break; // the recipe's order matters; do not attempt later steps once one fails
            }
            if (!OriginAllowlist.isAllowedOrigin(safe(page::url), config.allowedOrigins)) {
                result.errors.add("Step " + (i + 1) + " navigated off the target's allowed origin; stopping.");
                break;
            }
        }
        result.stepsExecuted = executed;
        currentStepIndex = config.steps.size(); // tag anything captured after the last step (e.g. a late confirmation call)

        extractOrderId();
        context.close();
    }

    /** Audit/log-safe description: action + selector/pattern only, NEVER the "value" (e.g. a test-card number). */
    private static String describe(int index, FlowStep step) {
        String what = switch (step.action) {
            case "click" -> "click " + step.selector;
            case "fill" -> "fill " + step.selector;
            case "waitForURL" -> "wait for " + step.pattern;
            default -> step.action;
        };
        return "Step " + (index + 1) + ": " + what;
    }

    /** A bare "id" is ambiguous (cart item, payment method, line item...), so it only counts as a match on
     *  a response whose own URL looks order-related; the more specific shapes (orderId, data.order.id, ...)
     *  already say what they mean by their field name alone and count anywhere. */
    private static final List<String> ORDER_ID_PATHS = List.of(
            "orderId", "order_id", "data.orderId", "data.order_id",
            "data.order.id", "data.order.orderId", "order.id", "order.orderId",
            "result.orderId", "payload.orderId",
            "data[0].id", "orders[0].id", "data.orders[0].id");
    private static final List<String> BARE_ID_PATHS = List.of("id", "data.id", "result.id", "payload.id", "response.id");

    /** Dot-path lookup, in two passes. Pass 1 looks at every response to a POST whose URL looks
     *  order-related (standard REST convention is POST /orders or POST /orders/checkout - but a site can
     *  also have OTHER order-related POSTs after the order already exists, e.g. a payment-confirmation
     *  call, whose own small, unrelated numeric id would otherwise beat the real one just for being
     *  captured later). Among every match found this way, the LARGEST numeric value wins: a real
     *  database order id is essentially always a much bigger, more-incremented number than an
     *  incidental small record id (a payment attempt count, a tracking stage, ...). Pass 2 is the
     *  original broad backward scan over every captured response, kept as a fallback for sites whose
     *  order creation call isn't a plain POST to an "order" URL. */
    private void extractOrderId() {
        String configured = config.orderIdPath == null || config.orderIdPath.isBlank() ? null : config.orderIdPath;
        // A configured path that is itself one of the ambiguous bare shapes (most recipes just leave the
        // field's default "id") is exactly as ambiguous as the built-in fallback - it must NOT skip the
        // URL gate just because the tester typed it in, or it defeats the gate for almost every recipe.
        boolean configuredIsBare = configured != null && BARE_ID_PATHS.contains(configured);
        List<String> specific = new ArrayList<>();
        if (configured != null && !configuredIsBare) specific.add(configured);
        for (String p : ORDER_ID_PATHS) if (!specific.contains(p)) specific.add(p);

        List<String> bare = new ArrayList<>();
        if (configuredIsBare) bare.add(configured);
        for (String p : BARE_ID_PATHS) if (!bare.contains(p)) bare.add(p);

        List<String> all = new ArrayList<>(specific);
        for (String p : bare) if (!all.contains(p)) all.add(p);

        String bestVal = null;
        String bestUrl = null;
        long bestNumeric = Long.MIN_VALUE;
        for (CapturedExchange ex : result.capturedExchanges) {
            if (!"POST".equalsIgnoreCase(ex.method)) continue;
            if (ex.url == null || !ex.url.toLowerCase(Locale.ROOT).contains("order")) continue;
            String val = findField(ex, all);
            if (val == null) continue;
            long numeric;
            try {
                numeric = Long.parseLong(val);
            } catch (NumberFormatException nfe) {
                if (bestVal == null) { bestVal = val; bestUrl = ex.url; } // keep the first non-numeric id as a fallback
                continue;
            }
            if (numeric > bestNumeric) {
                bestNumeric = numeric;
                bestVal = val;
                bestUrl = ex.url;
            }
        }
        if (bestVal != null) {
            result.extractedOrderId = bestVal;
            result.orderDetailUrl = bestUrl;
            return;
        }

        for (int i = result.capturedExchanges.size() - 1; i >= 0; i--) {
            CapturedExchange ex = result.capturedExchanges.get(i);
            String val = findField(ex, specific);
            if (val != null) {
                result.extractedOrderId = val;
                result.orderDetailUrl = ex.url;
                return;
            }
            boolean urlLooksLikeOrder = ex.url != null && ex.url.toLowerCase(Locale.ROOT).contains("order");
            if (urlLooksLikeOrder) {
                val = findField(ex, bare);
                if (val != null) {
                    result.extractedOrderId = val;
                    result.orderDetailUrl = ex.url;
                    return;
                }
            }
        }
        result.errors.add("Could not find an order id at \"" + (configured == null ? "orderId" : configured)
                + "\" or any common pattern in an order-related response.");
    }

    private static String findField(CapturedExchange ex, List<String> paths) {
        if (ex.body == null || ex.body.isBlank()) return null;
        JsonNode node;
        try {
            node = JSON.readTree(ex.body);
        } catch (Exception ignored) {
            return null; // not JSON
        }
        for (String path : paths) {
            String val = LoginSupport.extractField(node, path);
            if (val != null && !val.isBlank()) return val;
        }
        return null;
    }

    /** Captures xhr/fetch/JSON traffic the same way the recon crawl's own hook does, except it keeps a
     *  bounded, truncated copy of the actual body (needed to extract the order id and scan for leaks) -
     *  never the request headers/body VALUES, and never anything off the allowed origin. */
    private void hookCapture(Page page) {
        page.onRequestFinished(request -> {
            try {
                String resourceType = request.resourceType();
                boolean apiLike = "xhr".equals(resourceType) || "fetch".equals(resourceType);
                Response response = request.response();
                String contentType = response == null ? null : response.headers().getOrDefault("content-type", null);
                boolean jsonLike = contentType != null && contentType.toLowerCase(Locale.ROOT).contains("json");
                if (!apiLike && !jsonLike) return;

                String url = request.url();
                if (!OriginAllowlist.isAllowedOrigin(url, config.allowedOrigins)) return;

                CapturedExchange ex = new CapturedExchange();
                ex.stepIndex = currentStepIndex;
                ex.method = request.method();
                ex.url = url;
                ex.contentType = contentType;
                if (response != null) {
                    ex.status = response.status();
                    if (jsonLike) {
                        String body = safe(response::text);
                        ex.body = truncate(body);
                    }
                }
                synchronized (result.capturedExchanges) {
                    result.capturedExchanges.add(ex);
                }
            } catch (Exception ex) {
                result.errors.add("Could not record a captured response: " + brief(ex.getMessage()));
            }
        });
    }

    private void writeProgress(int stepIndex, int totalSteps, String description) {
        try {
            ObjectNode n = JSON.createObjectNode();
            n.put("stepIndex", stepIndex);
            n.put("totalSteps", totalSteps);
            n.put("description", description);
            Files.writeString(outDir.resolve("progress.json"), n.toString(), StandardCharsets.UTF_8);
        } catch (IOException ignored) {
            // best effort - a live-progress file never fails the run
        }
    }

    private static String truncate(String s) {
        if (s == null) return null;
        return s.length() <= MAX_BODY_CHARS ? s : s.substring(0, MAX_BODY_CHARS);
    }

    private interface Supplier<T> { T get() throws Exception; }

    private static <T> T safe(Supplier<T> s) {
        try { return s.get(); } catch (Exception ex) { return null; }
    }

    private static String brief(String s) {
        if (s == null) return "";
        String t = s.replaceAll("\\s+", " ").strip();
        return t.length() <= 300 ? t : t.substring(0, 297) + "...";
    }

    private static void writeResult(Path outDir, FlowResult result) throws IOException {
        Files.createDirectories(outDir);
        ObjectMapper m = JSON;
        ObjectNode root = m.createObjectNode();
        root.put("stepsExecuted", result.stepsExecuted);
        if (result.extractedOrderId != null) root.put("extractedOrderId", result.extractedOrderId);
        if (result.orderDetailUrl != null) root.put("orderDetailUrl", result.orderDetailUrl);
        ArrayNode exchanges = root.putArray("capturedExchanges");
        for (CapturedExchange ex : result.capturedExchanges) {
            ObjectNode n = m.createObjectNode();
            n.put("stepIndex", ex.stepIndex);
            if (ex.method != null) n.put("method", ex.method);
            if (ex.url != null) n.put("url", ex.url);
            if (ex.status != null) n.put("status", ex.status);
            if (ex.contentType != null) n.put("contentType", ex.contentType);
            if (ex.body != null) n.put("body", ex.body);
            exchanges.add(n);
        }
        ArrayNode errors = root.putArray("errors");
        for (String e : result.errors) errors.add(e);

        Files.writeString(outDir.resolve("flow-result.json"), root.toString(), StandardCharsets.UTF_8);
    }

    // ---- config and result models ----

    static final class FlowConfig {
        String baseUrl;
        int timeoutSeconds = 600;
        List<String> allowedOrigins = List.of();
        IdentityConfig identity;
        List<FlowStep> steps = new ArrayList<>();
        String orderIdPath = "id";

        static FlowConfig read(Path path) throws IOException {
            JsonNode n = JSON.readTree(Files.readString(path, StandardCharsets.UTF_8));
            FlowConfig c = new FlowConfig();
            c.baseUrl = n.path("baseUrl").asText(null);
            if (c.baseUrl == null || c.baseUrl.isBlank()) throw new IllegalArgumentException("baseUrl is required");
            c.timeoutSeconds = n.path("timeoutSeconds").asInt(600);
            c.orderIdPath = n.path("orderIdPath").asText("id");
            List<String> origins = new ArrayList<>();
            n.path("allowedOrigins").forEach(o -> origins.add(o.asText()));
            c.allowedOrigins = origins.isEmpty() ? List.of(OriginAllowlist.originOf(c.baseUrl)) : origins;

            JsonNode idNode = n.path("identity");
            if (idNode.isObject()) {
                IdentityConfig id = new IdentityConfig();
                id.loginUrl = idNode.path("loginUrl").asText(null);
                id.usernameField = idNode.path("usernameField").asText("email");
                id.passwordField = idNode.path("passwordField").asText("password");
                id.username = idNode.path("username").asText(null);
                id.password = idNode.path("password").asText(null);
                id.tokenPath = idNode.path("tokenPath").asText(null);
                id.sessionType = idNode.path("sessionType").asText("HEADER_BEARER");
                if (id.loginUrl != null && id.username != null && id.password != null) c.identity = id;
            }
            if (c.identity == null) {
                throw new IllegalArgumentException("A guided flow needs a test identity to log in as.");
            }

            List<FlowStep> steps = new ArrayList<>();
            for (JsonNode s : n.path("steps")) {
                FlowStep step = new FlowStep();
                step.action = s.path("action").asText(null);
                if (!KNOWN_ACTIONS.contains(step.action)) {
                    throw new IllegalArgumentException("Unknown step action \"" + step.action + "\"");
                }
                step.selector = textOrNull(s, "selector");
                step.value = textOrNull(s, "value");
                step.pattern = textOrNull(s, "pattern");
                steps.add(step);
            }
            if (steps.isEmpty()) throw new IllegalArgumentException("A guided flow needs at least one step.");
            c.steps = steps;
            return c;
        }

        private static String textOrNull(JsonNode node, String field) {
            JsonNode v = node.path(field);
            return v.isMissingNode() || v.isNull() ? null : v.asText(null);
        }
    }

    static final class FlowStep {
        String action, selector, value, pattern;
    }

    static final class FlowResult {
        int stepsExecuted;
        String extractedOrderId;
        String orderDetailUrl;
        List<CapturedExchange> capturedExchanges = new ArrayList<>();
        List<String> errors = new ArrayList<>();
    }

    static final class CapturedExchange {
        int stepIndex;
        String method, url, contentType, body;
        Integer status;
    }
}
