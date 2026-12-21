package com.sentinelops.service.logic;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sentinelops.entity.Severity;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Phase 6 of the logic-testing engine: the attacks that boil down to "send one manipulated request and
 * read the response/headers" - CORS (WATK-01), clickjacking (WATK-02), open redirect (WATK-03), a
 * reverse-proxy trusting a client-supplied forwarded-host header (WATK-04), server-side template
 * injection (WATK-05), CRLF/header injection (WATK-06), SSRF (WATK-07, best-effort - a true blind SSRF
 * needs an out-of-band listener this platform does not run, so it is never auto-confirmed, only flagged
 * for manual review), and a secondary token working with no primary authentication at all (WATK-08, the
 * generalized shape of a real finding on this platform: a cart_token alone, with no Authorization header,
 * granted full read/write on another customer's cart).
 * <p>WATK-04 tests {@code X-Forwarded-Host} rather than rewriting the real {@code Host} header: the JDK
 * HTTP client refuses to set the restricted {@code Host} header at all, and trusting a forwarded-host
 * header is the realistic variant of this bug on anything sitting behind a reverse proxy (which this
 * platform always talks through) - exactly what a password-reset-link or canonical-URL generator is most
 * often tricked by in practice.</p>
 */
@Component
public class WebAttackChecks {

    public enum Verdict { VULNERABLE, NOT_VULNERABLE, NEEDS_MANUAL_REVIEW }

    public record Result(String checkId, String title, Verdict verdict, Severity severity, String location,
                         String description, String remediation) {
        static Result clean(String checkId, String title, String location) {
            return new Result(checkId, title, Verdict.NOT_VULNERABLE, Severity.INFORMATIONAL, location, null, null);
        }
        static Result review(String checkId, String title, String location, String why) {
            return new Result(checkId, title, Verdict.NEEDS_MANUAL_REVIEW, Severity.INFORMATIONAL, location, why, null);
        }
    }

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String CANARY_ORIGIN = "https://sentinelops-cors-canary.invalid";
    private static final String CRLF_MARKER = "X-Sentinelops-Crlf-Probe";
    private static final List<String> SSTI_PAYLOADS = List.of("{{7*111}}", "${7*111}", "#{7*111}", "<%= 7*111 %>");
    private static final String SSTI_EVALUATED = "777";

    private final WebAttackHttpClient http;

    public WebAttackChecks(WebAttackHttpClient http) {
        this.http = http;
    }

    private boolean ok(int status) { return status >= 200 && status < 300; }
    private boolean redirect(int status) { return status >= 300 && status < 400; }

    // ---- WATK-01: CORS -------------------------------------------------------------------------------

    public Result checkCors(String method, String url) {
        String checkId = "WATK-01", title = "Cross-origin requests from an arbitrary origin are allowed with credentials";
        WebAttackHttpClient.Result res;
        try {
            res = http.send(method == null ? "GET" : method, url, null, Map.of("Origin", CANARY_ORIGIN));
        } catch (Exception ex) {
            return Result.review(checkId, title, url, "The request could not be sent: " + ex.getClass().getSimpleName());
        }
        String allowOrigin = res.header("Access-Control-Allow-Origin");
        String allowCreds = res.header("Access-Control-Allow-Credentials");
        boolean reflected = CANARY_ORIGIN.equals(allowOrigin);
        boolean wildcardWithCreds = "*".equals(allowOrigin) && "true".equalsIgnoreCase(allowCreds);
        if (reflected && "true".equalsIgnoreCase(allowCreds)) {
            return new Result(checkId, title, Verdict.VULNERABLE, Severity.HIGH, url,
                    "Sending Origin: " + CANARY_ORIGIN + " (an arbitrary, unrelated origin) got it reflected back as "
                            + "Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true. Any website can now "
                            + "make the victim's browser send authenticated requests here and read the response.",
                    "Validate Origin against an explicit allow-list server-side; never reflect an arbitrary Origin "
                            + "back when credentials are allowed.");
        }
        if (reflected) {
            return new Result(checkId, title, Verdict.VULNERABLE, Severity.MEDIUM, url,
                    "Sending Origin: " + CANARY_ORIGIN + " (an arbitrary, unrelated origin) got it reflected back as "
                            + "Access-Control-Allow-Origin (no credentials allowed this time, but the policy itself "
                            + "accepts any origin rather than an allow-list).",
                    "Validate Origin against an explicit allow-list server-side instead of reflecting whatever was sent.");
        }
        if (wildcardWithCreds) {
            return new Result(checkId, title, Verdict.VULNERABLE, Severity.MEDIUM, url,
                    "Access-Control-Allow-Origin: * was returned together with Access-Control-Allow-Credentials: true. "
                            + "Browsers reject this combination, but a server that sends it is one Allow-Origin edit away "
                            + "from a real vulnerability, and some non-browser clients honour it anyway.",
                    "Never pair a wildcard origin with Access-Control-Allow-Credentials: true.");
        }
        return Result.clean(checkId, title, url);
    }

    // ---- WATK-02: clickjacking -------------------------------------------------------------------------

    public Result checkClickjacking(String url) {
        String checkId = "WATK-02", title = "Page can be framed by any origin (clickjacking)";
        WebAttackHttpClient.Result res;
        try {
            res = http.send("GET", url, null, Map.of());
        } catch (Exception ex) {
            return Result.review(checkId, title, url, "The request could not be sent: " + ex.getClass().getSimpleName());
        }
        String xfo = res.header("X-Frame-Options");
        String csp = res.header("Content-Security-Policy");
        boolean hasXfo = xfo != null && (xfo.equalsIgnoreCase("DENY") || xfo.equalsIgnoreCase("SAMEORIGIN"));
        boolean hasFrameAncestors = csp != null && csp.toLowerCase().contains("frame-ancestors");
        if (hasXfo || hasFrameAncestors) {
            return Result.clean(checkId, title, url);
        }
        return new Result(checkId, title, Verdict.VULNERABLE, Severity.MEDIUM, url,
                "Neither X-Frame-Options (DENY/SAMEORIGIN) nor a Content-Security-Policy frame-ancestors directive "
                        + "was present. Any site can embed this page in an <iframe> and trick a user into clicking "
                        + "through an invisible/disguised overlay.",
                "Send X-Frame-Options: DENY (or SAMEORIGIN if framing by the app itself is needed) and/or a "
                        + "Content-Security-Policy with frame-ancestors restricted to trusted origins.");
    }

    // ---- WATK-03: open redirect -------------------------------------------------------------------------

    public Result checkOpenRedirect(String url, String queryParam, String redirectTarget) {
        String checkId = "WATK-03", title = "Open redirect to an attacker-controlled domain";
        if (queryParam == null || queryParam.isBlank() || redirectTarget == null || redirectTarget.isBlank()) {
            return Result.review(checkId, title, url, "No query parameter / redirect target configured to test.");
        }
        String probeUrl = withQueryParam(url, queryParam, redirectTarget);
        WebAttackHttpClient.Result res;
        try {
            res = http.send("GET", probeUrl, null, Map.of());
        } catch (Exception ex) {
            return Result.review(checkId, title, probeUrl, "The request could not be sent: " + ex.getClass().getSimpleName());
        }
        if (!redirect(res.status())) {
            return Result.review(checkId, title, probeUrl,
                    "The server responded " + res.status() + " (no HTTP redirect). If this parameter drives a "
                            + "client-side (JavaScript) redirect instead, an HTTP-level probe cannot see that; check "
                            + "manually in a browser.");
        }
        String location = res.header("Location");
        if (location != null && hostOf(location).equalsIgnoreCase(hostOf(redirectTarget))) {
            return new Result(checkId, title, Verdict.VULNERABLE, Severity.MEDIUM, probeUrl,
                    "Setting " + queryParam + "=" + redirectTarget + " made the server redirect (status " + res.status()
                            + ") straight to that attacker-controlled host via its Location header: " + location
                            + ". This enables phishing and can be chained with OAuth/token-leak attacks that rely on "
                            + "an open redirect on a trusted domain.",
                    "Only redirect to a server-side allow-list of known-safe paths/hosts; never redirect to a "
                            + "caller-supplied absolute URL.");
        }
        return Result.clean(checkId, title, probeUrl);
    }

    // ---- WATK-04: forwarded-host trust -------------------------------------------------------------------

    public Result checkForwardedHostTrust(String url) {
        return checkForwardedHostTrust("GET", url, null);
    }

    public Result checkForwardedHostTrust(String method, String url, String bodyTemplate) {
        String checkId = "WATK-04", title = "Server trusts a client-supplied X-Forwarded-Host header";
        String canaryHost = "sentinelops-forwarded-host-canary.invalid";
        String httpMethod = (method == null || method.isBlank()) ? "GET" : method;
        WebAttackHttpClient.Result baseline;
        WebAttackHttpClient.Result probed;
        try {
            baseline = http.send(httpMethod, url, bodyTemplate, Map.of());
            probed = http.send(httpMethod, url, bodyTemplate,
                    Map.of("X-Forwarded-Host", canaryHost, "X-Forwarded-Proto", "https"));
        } catch (Exception ex) {
            return Result.review(checkId, title, url, "The request could not be sent: " + ex.getClass().getSimpleName());
        }
        boolean canaryInBody = probed.body() != null && probed.body().contains(canaryHost);
        boolean canaryInLocation = canaryHost.equalsIgnoreCase(hostOf(String.valueOf(probed.header("Location"))));
        if (canaryInBody || canaryInLocation) {
            return new Result(checkId, title, Verdict.VULNERABLE, Severity.MEDIUM, url,
                    "Sending X-Forwarded-Host: " + canaryHost + " caused the server's own response to echo that "
                            + "attacker-controlled host back (in " + (canaryInLocation ? "a Location header" : "the body")
                            + "). Anything built from this (password-reset links, canonical URLs, redirects) can be "
                            + "poisoned to point at an attacker's domain.",
                    "Never build an absolute URL from a client-supplied forwarded-host header; use a fixed, "
                            + "server-configured canonical hostname instead.");
        }
        if (baseline.status() != probed.status()) {
            return Result.review(checkId, title, url,
                    "The response status changed (" + baseline.status() + " -> " + probed.status() + ") when an "
                            + "X-Forwarded-Host header was added, but the canary host was not found reflected anywhere "
                            + "obvious - worth a manual look.");
        }
        return Result.clean(checkId, title, url);
    }

    // ---- WATK-05: SSTI ---------------------------------------------------------------------------------

    public Result checkSsti(String method, String url, String bodyTemplate, String field, String location) {
        String checkId = "WATK-05", title = "Server-side template injection";
        if (field == null || field.isBlank()) {
            return Result.review(checkId, title, url, "No field configured to inject a template payload into.");
        }
        for (String payload : SSTI_PAYLOADS) {
            String probeUrl = url;
            String probeBody = bodyTemplate;
            if ("QUERY".equalsIgnoreCase(location)) {
                probeUrl = withQueryParam(url, field, payload);
            } else {
                probeBody = injectBodyField(bodyTemplate, field, payload);
                if (probeBody == null) continue;
            }
            WebAttackHttpClient.Result res;
            try {
                res = http.send(method == null ? "POST" : method, probeUrl, probeBody, Map.of());
            } catch (Exception ex) {
                continue;
            }
            if (res.body() != null && res.body().contains(SSTI_EVALUATED)) {
                return new Result(checkId, title, Verdict.VULNERABLE, Severity.CRITICAL, probeUrl,
                        "Submitting the template expression \"" + payload + "\" in \"" + field + "\" came back with "
                                + "its evaluated result (" + SSTI_EVALUATED + ") in the response, meaning the server "
                                + "executed it as a template rather than treating it as plain text. Server-side "
                                + "template injection frequently escalates to full remote code execution.",
                        "Never feed user-controlled input into a template engine's render step; treat it strictly "
                                + "as data, and use a logic-less/sandboxed templating mode if user content must be "
                                + "templated at all.");
            }
        }
        return Result.clean(checkId, title, url);
    }

    // ---- WATK-06: CRLF / header injection ---------------------------------------------------------------

    public Result checkCrlfInjection(String method, String url, String bodyTemplate, String field, String location) {
        String checkId = "WATK-06", title = "CRLF / HTTP response-splitting header injection";
        if (field == null || field.isBlank()) {
            return Result.review(checkId, title, url, "No field configured to inject a CRLF payload into.");
        }
        String payload = "sentinelops\r\n" + CRLF_MARKER + ": injected";
        String probeUrl = url;
        String probeBody = bodyTemplate;
        if ("QUERY".equalsIgnoreCase(location)) {
            probeUrl = withQueryParam(url, field, URLEncoder.encode(payload, StandardCharsets.UTF_8));
        } else {
            probeBody = injectBodyField(bodyTemplate, field, payload);
            if (probeBody == null) return Result.review(checkId, title, url, "Could not build a request body with the payload.");
        }
        WebAttackHttpClient.Result res;
        try {
            res = http.send(method == null ? "GET" : method, probeUrl, probeBody, Map.of());
        } catch (Exception ex) {
            return Result.review(checkId, title, probeUrl, "The request could not be sent: " + ex.getClass().getSimpleName());
        }
        if (res.headers().containsKey(CRLF_MARKER.toLowerCase())) {
            return new Result(checkId, title, Verdict.VULNERABLE, Severity.HIGH, probeUrl,
                    "Submitting a CR/LF-containing value in \"" + field + "\" caused the server's response to include "
                            + "an extra, attacker-injected header (" + CRLF_MARKER + "). This is HTTP response "
                            + "splitting / header injection and can be used to set rogue cookies, poison a cache, or "
                            + "smuggle a second response.",
                    "Strip or reject CR/LF characters from any user input before it is written into a response "
                            + "header; let the HTTP library's own header-setting API validate values rather than "
                            + "concatenating raw strings.");
        }
        return Result.clean(checkId, title, probeUrl);
    }

    // ---- WATK-07: SSRF (best-effort) --------------------------------------------------------------------

    public Result checkSsrf(String method, String url, String bodyTemplate, String field, String location, String calloutUrl) {
        String checkId = "WATK-07", title = "Possible server-side request forgery";
        if (field == null || field.isBlank() || calloutUrl == null || calloutUrl.isBlank()) {
            return Result.review(checkId, title, url, "No field / callout URL configured to test.");
        }
        String probeUrl = url;
        String probeBody = bodyTemplate;
        if ("QUERY".equalsIgnoreCase(location)) {
            probeUrl = withQueryParam(url, field, calloutUrl);
        } else {
            probeBody = injectBodyField(bodyTemplate, field, calloutUrl);
            if (probeBody == null) return Result.review(checkId, title, url, "Could not build a request body with the callout URL.");
        }
        WebAttackHttpClient.Result res;
        try {
            res = http.send(method == null ? "POST" : method, probeUrl, probeBody, Map.of());
        } catch (Exception ex) {
            return Result.review(checkId, title, probeUrl, "The request could not be sent: " + ex.getClass().getSimpleName());
        }
        if (!ok(res.status()) && res.status() < 500) {
            return Result.clean(checkId, title, probeUrl);
        }
        return Result.review(checkId, title, probeUrl,
                "The server accepted \"" + field + "\" = " + calloutUrl + " (status " + res.status() + ") without "
                        + "rejecting it outright. Blind SSRF cannot be confirmed from the response alone - check "
                        + "whether " + calloutUrl + " (an out-of-band listener you control) actually recorded an "
                        + "inbound request from this server before treating this as confirmed.");
    }

    // ---- WATK-08: secondary token works with no primary authentication ------------------------------------

    public Result checkTokenBinding(String method, String url, String headerName, String tokenValue) {
        String checkId = "WATK-08", title = "Secondary token grants access with no primary authentication";
        if (headerName == null || headerName.isBlank() || tokenValue == null || tokenValue.isBlank()) {
            return Result.review(checkId, title, url, "No header name / token value configured to replay.");
        }
        WebAttackHttpClient.Result res;
        try {
            res = http.send(method == null ? "GET" : method, url, null, Map.of(headerName, tokenValue));
        } catch (Exception ex) {
            return Result.review(checkId, title, url, "The request could not be sent: " + ex.getClass().getSimpleName());
        }
        if (ok(res.status())) {
            return new Result(checkId, title, Verdict.VULNERABLE, Severity.HIGH, url,
                    "Sending only " + headerName + " (no Authorization bearer token, no cookie, no password) was "
                            + "enough to get a " + res.status() + " success response from " + url + ". A secondary, "
                            + "possession-based token is acting as a full credential with no binding check against "
                            + "the caller's real session/identity.",
                    "Require the normal session/Authorization credential for this resource and verify it resolves "
                            + "to the record's owner; treat the secondary token as a lookup convenience at most, "
                            + "never as a standalone credential.");
        }
        return Result.clean(checkId, title, url);
    }

    // ---- shared helpers ----------------------------------------------------------------------------------

    private static String withQueryParam(String url, String param, String value) {
        try {
            URI u = URI.create(url);
            Map<String, String> params = new LinkedHashMap<>();
            if (u.getRawQuery() != null) {
                for (String pair : u.getRawQuery().split("&")) {
                    if (pair.isBlank()) continue;
                    int eq = pair.indexOf('=');
                    String k = eq >= 0 ? pair.substring(0, eq) : pair;
                    String v = eq >= 0 ? pair.substring(eq + 1) : "";
                    params.put(k, v);
                }
            }
            params.put(param, URLEncoder.encode(value, StandardCharsets.UTF_8));
            StringBuilder query = new StringBuilder();
            params.forEach((k, v) -> {
                if (!query.isEmpty()) query.append('&');
                query.append(k).append('=').append(v);
            });
            String base = url.contains("?") ? url.substring(0, url.indexOf('?')) : url;
            return base + "?" + query;
        } catch (Exception ex) {
            return url + (url.contains("?") ? "&" : "?") + param + "=" + URLEncoder.encode(value, StandardCharsets.UTF_8);
        }
    }

    private static String injectBodyField(String bodyTemplate, String field, String value) {
        try {
            ObjectNode node = bodyTemplate == null || bodyTemplate.isBlank()
                    ? JSON.createObjectNode() : (ObjectNode) JSON.readTree(bodyTemplate);
            node.put(field, value);
            return node.toString();
        } catch (Exception ex) {
            return null;
        }
    }

    private static String hostOf(String url) {
        try {
            return URI.create(url).getHost() == null ? "" : URI.create(url).getHost();
        } catch (Exception ex) {
            return "";
        }
    }
}
