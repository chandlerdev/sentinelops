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
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Entry point run INSIDE the ephemeral recon-runner Docker container (never inside the backend's own
 * JVM). Takes a config file and an output directory, crawls one authorized target read-only, and writes
 * a single {@code recon-result.json}. Never follows a link off the configured origin allowlist, and
 * never submits any form besides the one explicit login step. See the class-level notes on each
 * private method for exactly what is and is not recorded.
 */
public final class ReconRunnerMain {

    private static final ObjectMapper JSON = new ObjectMapper();

    /** Matches a secret-looking key=value pair in JS source; only the match is hashed, never stored raw. */
    private static final Pattern SECRET_LIKE = Pattern.compile(
            "(?i)(api[_-]?key|secret|token|password|client[_-]?secret)\\s*[:=]\\s*[\"']([^\"']{6,})[\"']");
    private static final Pattern API_BASE_URL = Pattern.compile("(?i)(apiBaseUrl|API_BASE_URL|baseURL)\\s*[:=]\\s*[\"']([^\"']+)[\"']");
    private static final Pattern SOURCE_MAP = Pattern.compile("(?i)#\\s*sourceMappingURL\\s*=\\s*(\\S+)");
    private static final Set<String> SENSITIVE_STORAGE_KEY_WORDS =
            Set.of("token", "password", "secret", "jwt", "session", "apikey", "api_key");

    /** Field NAMES (never values) that suggest a JSON API response is handing an ordinary, authenticated
     *  caller more than it should - internal cost/business data, another user's PII, or credentials - the
     *  kind of thing a product/listing endpoint has no business returning to a regular customer. Checked
     *  as a case-insensitive substring of the field name, same approach as {@link #SENSITIVE_STORAGE_KEY_WORDS}. */
    private static final Set<String> SENSITIVE_FIELD_WORDS = Set.of(
            "cost_price", "costprice", "wholesale", "margin", "supplier", "internal_note", "internalnote",
            "private_note", "admin_note", "is_admin", "isadmin", "password", "password_hash", "passwordhash",
            "secret", "api_key", "apikey", "ssn", "social_security", "ein", "tax_id", "taxid",
            "bank_account", "routing_number", "card_number", "cardnumber", "cvv", "cvc",
            "date_of_birth", "dob", "salary", "employee_id", "warehouse", "stock_location", "internal_id");
    private static final int SENSITIVE_SCAN_MAX_DEPTH = 3;
    private static final int SENSITIVE_SCAN_MAX_NODES = 500;
    private static final int HIDDEN_LINK_MAX_PER_PAGE = 5;

    /** Finds links that only exist inside CSS/attribute-hidden markup (display:none, visibility:hidden,
     *  the HTML `hidden` attribute), whether as an {@code <a href>} or an inline {@code onclick} navigation,
     *  walking up to each ancestor so a hidden *container* around a plain link still counts. Returns the
     *  hidden and visible href sets separately so the caller can tell which hidden links are NOT also
     *  reachable from the visible page (the actual disclosure signal). */
    private static final String HIDDEN_LINKS_JS =
            "(() => {" +
            "  function isHidden(el) {" +
            "    while (el && el.nodeType === 1) {" +
            "      const cs = window.getComputedStyle(el);" +
            "      if (cs.display === 'none' || cs.visibility === 'hidden' || el.hidden) return true;" +
            "      el = el.parentElement;" +
            "    }" +
            "    return false;" +
            "  }" +
            "  const hidden = new Set(); const visible = new Set();" +
            "  document.querySelectorAll('a[href]').forEach(a => {" +
            "    const href = a.getAttribute('href');" +
            "    if (href) (isHidden(a) ? hidden : visible).add(href);" +
            "  });" +
            "  document.querySelectorAll('[onclick]').forEach(el => {" +
            "    const oc = el.getAttribute('onclick') || '';" +
            "    const m = oc.match(/location(?:\\.href)?\\s*=\\s*['\"]([^'\"]+)['\"]/);" +
            "    if (m) (isHidden(el) ? hidden : visible).add(m[1]);" +
            "  });" +
            "  return { hidden: Array.from(hidden), visible: Array.from(visible) };" +
            "})()";

    public static void main(String[] args) {
        // Dispatch: the SAME jar/image also runs the guided business-flow runner, picked by a leading
        // "flow" argument so the Docker image/entrypoint never has to change for that feature.
        if (args.length > 0 && "flow".equals(args[0])) {
            FlowRunnerMain.main(java.util.Arrays.copyOfRange(args, 1, args.length));
            return;
        }
        if (args.length < 2) {
            System.err.println("Usage: ReconRunnerMain <config.json> <outputDir>");
            System.exit(2);
        }
        Path configPath = Path.of(args[0]);
        Path outDir = Path.of(args[1]);
        Config config;
        try {
            config = Config.read(configPath);
        } catch (Exception ex) {
            System.err.println("Could not read config: " + ex.getMessage());
            System.exit(2);
            return;
        }

        ReconResult result = new ReconResult();
        try (Playwright playwright = Playwright.create()) {
            Browser browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setHeadless(true));
            try {
                new ReconRunnerMain(config, result, outDir).run(browser);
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

    private final Config config;
    private final ReconResult result;
    private final Set<String> visitedPages = new LinkedHashSet<>();
    private final Set<String> seenEndpoints = new LinkedHashSet<>(); // "METHOD url"
    private final Set<String> inspectedScripts = new LinkedHashSet<>();
    private final Deque<String[]> queue = new ArrayDeque<>(); // {url, sourceLinkFrom}
    private final LiveScreenshot liveScreenshot;
    private volatile String currentPageUrl = "";

    private ReconRunnerMain(Config config, ReconResult result, Path outDir) {
        this.config = config;
        this.result = result;
        this.liveScreenshot = new LiveScreenshot(outDir);
    }

    private void run(Browser browser) {
        BrowserContext context = browser.newContext();
        Page page = context.newPage();
        hookNetworkCapture(page);

        if (config.identity != null) {
            attemptLogin(context, config.identity);
        }

        queue.add(new String[] { config.baseUrl, null });
        Instant deadline = Instant.now().plusSeconds(Math.max(30, config.timeoutSeconds));
        while (!queue.isEmpty() && visitedPages.size() < config.maxPages && Instant.now().isBefore(deadline)) {
            String[] next = queue.poll();
            String url = next[0];
            if (visitedPages.contains(url) || !OriginAllowlist.isAllowedOrigin(url, config.allowedOrigins)) continue;
            visitedPages.add(url);
            visitPage(page, url, next[1]);
        }
        result.pagesVisited = visitedPages.size();
        context.close();
    }

    /**
     * One explicit login step: POSTs JSON credentials to the identity's login API (the same way every
     * other logic-test feature in this platform logs in — {@code loginUrl}/{@code usernameField}/
     * {@code passwordField} are JSON body keys here, not an HTML form). Uses the browser context's own
     * {@code request()} so any Set-Cookie on the response lands in the same cookie jar the browser's later
     * page navigations use; for a bearer-token session, the extracted token is attached to every later
     * request in this context. Never submits any form found later during the crawl.
     */
    private void attemptLogin(BrowserContext context, IdentityConfig identity) {
        LoginSupport.LoginOutcome outcome = LoginSupport.attemptLogin(context, identity);
        if (!outcome.success) {
            result.errors.add((outcome.error != null ? outcome.error : "Login failed") + " (continuing unauthenticated).");
        }
    }

    /** Observed only — no attack payload, and the only form ever submitted is the login form above. */
    private void visitPage(Page page, String url, String sourceLinkFrom) {
        currentPageUrl = url;
        try {
            page.navigate(url, new Page.NavigateOptions().setTimeout(20000));
            page.waitForLoadState(LoadState.DOMCONTENTLOADED, new Page.WaitForLoadStateOptions().setTimeout(15000));
        } catch (Exception ex) {
            result.errors.add("Could not load " + url + ": " + brief(ex.getMessage()));
            return;
        }
        liveScreenshot.capture(page); // observational only - see LiveScreenshot's class-level notes

        String title = safe(() -> page.title());
        int formsCount = safe(() -> (int) page.locator("form").count());
        PageRecord rec = new PageRecord();
        rec.url = url;
        rec.title = title;
        rec.formsCount = formsCount;
        rec.sourceLinkFrom = sourceLinkFrom;
        result.pages.add(rec);

        discoverLinks(page, url);
        inspectScripts(page, url);
        inspectStorage(page, url);
        inspectHiddenContent(page, url);
    }

    /** Flags links that exist only inside hidden HTML - invisible on the rendered page but readable by
     *  anyone who views the page source. Only the hidden URL and the page it was found on are recorded;
     *  that's the disclosure itself, not a secret value, so unlike the js/storage/data-exposure scans
     *  above it is fine to keep verbatim. */
    private void inspectHiddenContent(Page page, String currentUrl) {
        Object raw;
        try {
            raw = page.evaluate(HIDDEN_LINKS_JS);
        } catch (Exception ex) {
            return;
        }
        if (!(raw instanceof Map<?, ?> map)) return;
        List<String> hidden = toStringList(map.get("hidden"));
        List<String> visible = toStringList(map.get("visible"));
        for (HiddenLinkFinding f : extractHiddenOnlyLinks(currentUrl, hidden, visible, config.allowedOrigins)) {
            result.hiddenLinkFindings.add(f);
        }
    }

    /** Pure (no Playwright) so it's unit-testable: given a page's hidden-markup hrefs and its
     *  visible-markup hrefs, returns the hidden ones that are NOT also reachable from the visible page,
     *  resolved to absolute same-origin URLs, capped per page. */
    static List<HiddenLinkFinding> extractHiddenOnlyLinks(String currentUrl, Collection<String> hiddenHrefs,
                                                            Collection<String> visibleHrefs, List<String> allowedOrigins) {
        List<HiddenLinkFinding> out = new ArrayList<>();
        Set<String> visibleResolved = new LinkedHashSet<>();
        for (String href : visibleHrefs) {
            String r = OriginAllowlist.resolve(currentUrl, href);
            if (r != null) visibleResolved.add(r);
        }
        Set<String> seen = new LinkedHashSet<>();
        for (String href : hiddenHrefs) {
            if (out.size() >= HIDDEN_LINK_MAX_PER_PAGE) break;
            String resolved = OriginAllowlist.resolve(currentUrl, href);
            if (resolved == null || !OriginAllowlist.isAllowedOrigin(resolved, allowedOrigins)) continue;
            if (visibleResolved.contains(resolved) || !seen.add(resolved)) continue;
            HiddenLinkFinding f = new HiddenLinkFinding();
            f.pageUrl = currentUrl;
            f.hiddenUrl = resolved;
            out.add(f);
        }
        return out;
    }

    private void discoverLinks(Page page, String currentUrl) {
        List<String> hrefs;
        try {
            Object raw = page.evaluate("Array.from(document.querySelectorAll('a[href]')).map(a => a.getAttribute('href'))");
            hrefs = toStringList(raw);
        } catch (Exception ex) {
            return;
        }
        for (String href : hrefs) {
            String resolved = OriginAllowlist.resolve(currentUrl, href);
            if (resolved == null) continue;
            if (!OriginAllowlist.isAllowedOrigin(resolved, config.allowedOrigins)) continue;
            if (visitedPages.contains(resolved)) continue;
            queue.add(new String[] { resolved, currentUrl });
        }
    }

    /** Fetches same-origin <script src> files and regex-scans them; only hashes of matches are kept. */
    private void inspectScripts(Page page, String currentUrl) {
        List<String> srcs;
        try {
            Object raw = page.evaluate("Array.from(document.querySelectorAll('script[src]')).map(s => s.getAttribute('src'))");
            srcs = toStringList(raw);
        } catch (Exception ex) {
            return;
        }
        for (String src : srcs) {
            String resolved = OriginAllowlist.resolve(currentUrl, src);
            if (resolved == null || !OriginAllowlist.isAllowedOrigin(resolved, config.allowedOrigins)) continue;
            if (!inspectedScripts.add(resolved)) continue;
            String body;
            try {
                APIResponse resp = page.context().request().get(resolved,
                        RequestOptions.create().setTimeout(10000));
                body = resp.text();
            } catch (Exception ex) {
                continue;
            }
            scanJsForFindings(resolved, body);
        }
    }

    private void scanJsForFindings(String file, String body) {
        if (body == null) return;
        Matcher m = SECRET_LIKE.matcher(body);
        while (m.find()) {
            addJsFinding(file, "secret-like-value", m.group(0));
        }
        m = API_BASE_URL.matcher(body);
        while (m.find()) {
            addJsFinding(file, "hardcoded-api-base-url", m.group(0));
        }
        m = SOURCE_MAP.matcher(body);
        if (m.find()) {
            addJsFinding(file, "source-map-reference", m.group(0));
        }
    }

    private void addJsFinding(String file, String type, String matchedText) {
        JsFinding f = new JsFinding();
        f.file = file;
        f.findingType = type;
        f.snippetHash = sha256(matchedText); // the raw match is never stored, only its hash
        result.jsFindings.add(f);
    }

    /** Flags only structural issues (missing flags, suspicious key NAMES) — never a stored value. */
    private void inspectStorage(Page page, String currentUrl) {
        try {
            for (Cookie c : page.context().cookies(List.of(currentUrl))) {
                if (!c.httpOnly || !c.secure) {
                    StorageFinding f = new StorageFinding();
                    f.storageType = "cookie";
                    f.key = c.name;
                    f.issue = (!c.httpOnly ? "missing HttpOnly" : "") + (!c.secure ? (c.httpOnly ? "" : "; ") + "missing Secure" : "");
                    result.storageFindings.add(f);
                }
            }
        } catch (Exception ignored) { /* cookie API not available for this page */ }

        try {
            Object raw = page.evaluate(
                    "(() => { const out = {}; " +
                    "try { for (let i=0;i<localStorage.length;i++){ out['local:'+localStorage.key(i)] = true; } } catch(e) {} " +
                    "try { for (let i=0;i<sessionStorage.length;i++){ out['session:'+sessionStorage.key(i)] = true; } } catch(e) {} " +
                    "return Object.keys(out); })()");
            for (String entry : toStringList(raw)) {
                String[] parts = entry.split(":", 2);
                if (parts.length != 2) continue;
                String storageType = parts[0].equals("local") ? "localStorage" : "sessionStorage";
                String key = parts[1];
                String lower = key.toLowerCase(Locale.ROOT);
                for (String word : SENSITIVE_STORAGE_KEY_WORDS) {
                    if (lower.contains(word)) {
                        StorageFinding f = new StorageFinding();
                        f.storageType = storageType;
                        f.key = key;
                        f.issue = "key name suggests sensitive content (\"" + word + "\")";
                        result.storageFindings.add(f);
                        break;
                    }
                }
            }
        } catch (Exception ignored) { /* storage may be unavailable (e.g. sandboxed iframe) */ }
    }

    /** Records headers/body/response NAMES only, so a token or secret VALUE can never land in the output. */
    private void hookNetworkCapture(Page page) {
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
                if (isFrameworkPagePrefetch(url)) return; // e.g. Next.js RSC segment fetch, not a real API call
                String method = request.method();
                String dedupeKey = method + " " + url;
                if (!seenEndpoints.add(dedupeKey)) return;

                EndpointRecord e = new EndpointRecord();
                e.method = method;
                e.url = url;
                e.callingPage = currentPageUrl;
                Map<String, String> reqHeaders = request.allHeaders();
                e.requestHeadersSummary = String.join(",", reqHeaders.keySet());
                e.authIndicator = reqHeaders.keySet().stream()
                        .anyMatch(h -> h.equalsIgnoreCase("authorization") || h.equalsIgnoreCase("cookie"));
                String query = safeQueryString(url);
                e.queryParams = query;
                e.requestBodySchema = topLevelKeysOf(safe(() -> request.postData()));
                if (response != null) {
                    e.responseStatus = response.status();
                    e.contentType = contentType;
                    if (jsonLike) {
                        String body = safe(() -> response.text());
                        e.responseSchema = topLevelKeysOf(body);
                        scanSensitiveFields(method, url, body);
                    }
                }
                result.endpoints.add(e);
            } catch (Exception ex) {
                result.errors.add("Could not record a request: " + brief(ex.getMessage()));
            }
        });
    }

    private static String safeQueryString(String url) {
        try {
            java.net.URI u = java.net.URI.create(url);
            return u.getQuery();
        } catch (Exception ex) {
            return null;
        }
    }

    /** Next.js (and similar SPA router) client-side navigations prefetch the next route's content via a
     *  plain {@code fetch()} call, which Playwright reports with resourceType "fetch" exactly like a real
     *  API call - and the browser/app happily attaches the same auth header/cookie it sends everywhere
     *  else on the site. Counting that as "this endpoint requires authentication" is wrong: it is a public
     *  PAGE route (e.g. the homepage, "/menu", "/reserve"), not a credential-gated API, and treating it as
     *  one produces a false "reachable with no session" finding for every such page. Next.js marks these
     *  requests with a "_rsc" query parameter; skip them rather than recording them as API endpoints. */
    static boolean isFrameworkPagePrefetch(String url) {
        String query = safeQueryString(url);
        if (query == null) return false;
        for (String param : query.split("&")) {
            String name = param.indexOf('=') >= 0 ? param.substring(0, param.indexOf('=')) : param;
            if ("_rsc".equals(name)) return true;
        }
        return false;
    }

    /** Walks a JSON response body (bounded depth/breadth) for field NAMES that suggest the endpoint is
     *  handing back more than an ordinary customer should see - never reads or stores the field's VALUE,
     *  only its name, the same way {@link #inspectStorage} only ever looks at storage key names. One
     *  finding per distinct (url, fieldName) pair per crawl; a human should confirm it's really sensitive
     *  before treating it as a leak, same caveat as every other recon finding type. */
    private void scanSensitiveFields(String method, String url, String body) {
        if (body == null || body.isBlank()) return;
        JsonNode node;
        try {
            node = JSON.readTree(body);
        } catch (Exception ex) {
            return; // not JSON
        }
        Set<String> matched = new LinkedHashSet<>();
        walkForSensitiveFieldNames(node, 0, new int[]{0}, matched);
        for (String fieldName : matched) {
            String dedupeKey = "field:" + method + " " + url + " " + fieldName;
            if (!seenEndpoints.add(dedupeKey)) continue;
            DataExposureFinding f = new DataExposureFinding();
            f.method = method;
            f.url = url;
            f.fieldName = fieldName;
            result.dataExposureFindings.add(f);
        }
    }

    private static void walkForSensitiveFieldNames(JsonNode node, int depth, int[] nodesScanned, Set<String> matched) {
        if (node == null || depth > SENSITIVE_SCAN_MAX_DEPTH || nodesScanned[0] >= SENSITIVE_SCAN_MAX_NODES) return;
        nodesScanned[0]++;
        if (node.isObject()) {
            Iterator<String> names = node.fieldNames();
            while (names.hasNext()) {
                String name = names.next();
                String lower = name.toLowerCase(Locale.ROOT).replace("-", "_");
                for (String word : SENSITIVE_FIELD_WORDS) {
                    if (lower.contains(word)) { matched.add(name); break; }
                }
                walkForSensitiveFieldNames(node.get(name), depth + 1, nodesScanned, matched);
            }
        } else if (node.isArray()) {
            for (JsonNode child : node) {
                walkForSensitiveFieldNames(child, depth + 1, nodesScanned, matched);
                if (nodesScanned[0] >= SENSITIVE_SCAN_MAX_NODES) return;
            }
        }
    }

    /** Top-level JSON key NAMES only, comma-joined; null for anything that isn't a JSON object. */
    private static String topLevelKeysOf(String jsonBody) {
        if (jsonBody == null || jsonBody.isBlank()) return null;
        try {
            JsonNode node = JSON.readTree(jsonBody);
            if (!node.isObject()) return null;
            List<String> names = new ArrayList<>();
            node.fieldNames().forEachRemaining(names::add);
            return String.join(",", names);
        } catch (Exception ex) {
            return null;
        }
    }

    private static List<String> toStringList(Object raw) {
        List<String> out = new ArrayList<>();
        if (raw instanceof List<?> list) {
            for (Object o : list) if (o != null) out.add(o.toString());
        }
        return out;
    }

    private interface Supplier<T> { T get() throws Exception; }

    private static <T> T safe(Supplier<T> s) {
        try { return s.get(); } catch (Exception ex) { return null; }
    }

    private static String sha256(String s) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(d);
        } catch (Exception ex) {
            return "unavailable";
        }
    }

    private static String brief(String s) {
        if (s == null) return "";
        String t = s.replaceAll("\\s+", " ").strip();
        return t.length() <= 300 ? t : t.substring(0, 297) + "...";
    }

    private static void writeResult(Path outDir, ReconResult result) throws IOException {
        Files.createDirectories(outDir);
        ObjectNode root = JSON.createObjectNode();
        root.put("pagesVisited", result.pagesVisited);
        root.set("pages", toArray(result.pages, p -> {
            ObjectNode n = JSON.createObjectNode();
            n.put("url", p.url);
            n.put("title", p.title);
            n.put("formsCount", p.formsCount);
            if (p.sourceLinkFrom != null) n.put("sourceLinkFrom", p.sourceLinkFrom);
            return n;
        }));
        root.set("endpoints", toArray(result.endpoints, e -> {
            ObjectNode n = JSON.createObjectNode();
            n.put("method", e.method);
            n.put("url", e.url);
            if (e.requestHeadersSummary != null) n.put("requestHeadersSummary", e.requestHeadersSummary);
            if (e.queryParams != null) n.put("queryParams", e.queryParams);
            if (e.requestBodySchema != null) n.put("requestBodySchema", e.requestBodySchema);
            if (e.responseStatus != null) n.put("responseStatus", e.responseStatus);
            if (e.contentType != null) n.put("contentType", e.contentType);
            if (e.responseSchema != null) n.put("responseSchema", e.responseSchema);
            n.put("authIndicator", e.authIndicator);
            if (e.callingPage != null) n.put("callingPage", e.callingPage);
            return n;
        }));
        root.set("jsFindings", toArray(result.jsFindings, f -> {
            ObjectNode n = JSON.createObjectNode();
            n.put("file", f.file);
            n.put("findingType", f.findingType);
            n.put("snippetHash", f.snippetHash);
            return n;
        }));
        root.set("storageFindings", toArray(result.storageFindings, f -> {
            ObjectNode n = JSON.createObjectNode();
            n.put("storageType", f.storageType);
            n.put("key", f.key);
            n.put("issue", f.issue);
            return n;
        }));
        root.set("dataExposureFindings", toArray(result.dataExposureFindings, f -> {
            ObjectNode n = JSON.createObjectNode();
            n.put("method", f.method);
            n.put("url", f.url);
            n.put("fieldName", f.fieldName);
            return n;
        }));
        root.set("hiddenLinkFindings", toArray(result.hiddenLinkFindings, f -> {
            ObjectNode n = JSON.createObjectNode();
            n.put("pageUrl", f.pageUrl);
            n.put("hiddenUrl", f.hiddenUrl);
            return n;
        }));
        ArrayNode errors = root.putArray("errors");
        for (String e : result.errors) errors.add(e);

        Files.writeString(outDir.resolve("recon-result.json"), root.toString(), StandardCharsets.UTF_8);
    }

    private interface NodeBuilder<T> { ObjectNode build(T t); }

    private static <T> ArrayNode toArray(List<T> list, NodeBuilder<T> builder) {
        ArrayNode arr = JSON.createArrayNode();
        for (T t : list) arr.add(builder.build(t));
        return arr;
    }

    // ---- config and result models ----

    static final class Config {
        String baseUrl;
        int maxPages = 25;
        int timeoutSeconds = 900;
        List<String> allowedOrigins = List.of();
        IdentityConfig identity;

        static Config read(Path path) throws IOException {
            JsonNode n = JSON.readTree(Files.readString(path, StandardCharsets.UTF_8));
            Config c = new Config();
            c.baseUrl = n.path("baseUrl").asText(null);
            if (c.baseUrl == null || c.baseUrl.isBlank()) throw new IllegalArgumentException("baseUrl is required");
            c.maxPages = n.path("maxPages").asInt(25);
            c.timeoutSeconds = n.path("timeoutSeconds").asInt(900);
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
            return c;
        }
    }

    static final class ReconResult {
        int pagesVisited;
        List<PageRecord> pages = new ArrayList<>();
        List<EndpointRecord> endpoints = new ArrayList<>();
        List<JsFinding> jsFindings = new ArrayList<>();
        List<StorageFinding> storageFindings = new ArrayList<>();
        List<DataExposureFinding> dataExposureFindings = new ArrayList<>();
        List<HiddenLinkFinding> hiddenLinkFindings = new ArrayList<>();
        List<String> errors = new ArrayList<>();
    }

    static final class PageRecord { String url, title, sourceLinkFrom; int formsCount; }

    static final class EndpointRecord {
        String method, url, requestHeadersSummary, queryParams, requestBodySchema, contentType, responseSchema, callingPage;
        Integer responseStatus;
        boolean authIndicator;
    }

    static final class JsFinding { String file, findingType, snippetHash; }

    static final class StorageFinding { String storageType, key, issue; }

    static final class DataExposureFinding { String method, url, fieldName; }

    static final class HiddenLinkFinding { String pageUrl, hiddenUrl; }
}
