package com.sentinelops.recon;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.microsoft.playwright.APIResponse;
import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.options.RequestOptions;

import java.util.Map;

/**
 * Shared login/session logic used by every browser-driven runner in this module (the read-only recon
 * crawl AND the guided business-flow runner): one explicit JSON login POST, then either a bearer token
 * (attached via {@link BrowserContext#setExtraHTTPHeaders}) or a cookie session (already in the context's
 * own cookie jar, since {@link BrowserContext#request()} shares it). This is the ONLY form either runner
 * is allowed to submit, besides whatever a business-flow recipe explicitly records as its own steps.
 */
public final class LoginSupport {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int MAX_BODY_CHARS = 20_000; // bounds result size; not a secrecy control

    private LoginSupport() {}

    /** {@code responseBodyTruncated} is a transient, in-memory convenience for callers that need to look
     *  at the login response (e.g. the guided flow's leak scan); the read-only recon crawl ignores it. */
    public static final class LoginOutcome {
        public final boolean success;
        public final String error;
        public final Integer httpStatus;
        public final String responseBodyTruncated;

        LoginOutcome(boolean success, String error, Integer httpStatus, String responseBodyTruncated) {
            this.success = success;
            this.error = error;
            this.httpStatus = httpStatus;
            this.responseBodyTruncated = responseBodyTruncated;
        }
    }

    public static LoginOutcome attemptLogin(BrowserContext context, IdentityConfig identity) {
        try {
            ObjectNode body = JSON.createObjectNode();
            body.put(identity.usernameField, identity.username);
            body.put(identity.passwordField, identity.password);
            APIResponse resp = context.request().post(identity.loginUrl,
                    RequestOptions.create().setData(body.toString()).setHeader("Content-Type", "application/json")
                            .setTimeout(15000));
            String text = safeText(resp);
            String truncated = truncate(text);
            if (!resp.ok()) {
                return new LoginOutcome(false, "Login failed: HTTP " + resp.status(), resp.status(), truncated);
            }
            if ("HEADER_BEARER".equalsIgnoreCase(identity.sessionType) && identity.tokenPath != null
                    && !identity.tokenPath.isBlank()) {
                JsonNode respJson = text == null ? null : JSON.readTree(text);
                String token = extractField(respJson, identity.tokenPath);
                if (token == null || token.isBlank()) {
                    return new LoginOutcome(false,
                            "Login succeeded but no token found at \"" + identity.tokenPath + "\"", resp.status(), truncated);
                }
                context.setExtraHTTPHeaders(Map.of("Authorization", "Bearer " + token));
            }
            // COOKIE sessions need nothing further: context.request() already shares this context's cookie jar.
            return new LoginOutcome(true, null, resp.status(), truncated);
        } catch (Exception ex) {
            return new LoginOutcome(false, "Login step failed: " + brief(ex.getMessage()), null, null);
        }
    }

    /** Dot-path lookup into a JSON tree, e.g. "data.token" or "data.orders[0].id" — returns the value as
     *  text, or null. Each segment may carry one or more trailing "[n]" array indices. */
    public static String extractField(JsonNode root, String dotPath) {
        if (root == null || dotPath == null || dotPath.isBlank()) return null;
        JsonNode cur = root;
        for (String rawPart : dotPath.split("\\.")) {
            String part = rawPart;
            int bracket = part.indexOf('[');
            String field = bracket < 0 ? part : part.substring(0, bracket);
            if (!field.isEmpty()) {
                if (cur == null || !cur.has(field)) return null;
                cur = cur.get(field);
            }
            String rest = bracket < 0 ? "" : part.substring(bracket);
            while (!rest.isEmpty()) {
                if (rest.charAt(0) != '[') return null;
                int close = rest.indexOf(']');
                if (close < 0) return null;
                int idx;
                try {
                    idx = Integer.parseInt(rest.substring(1, close));
                } catch (NumberFormatException nfe) {
                    return null;
                }
                if (cur == null || !cur.isArray() || idx < 0 || idx >= cur.size()) return null;
                cur = cur.get(idx);
                rest = rest.substring(close + 1);
            }
        }
        return cur == null || cur.isNull() ? null : cur.asText(null);
    }

    private static String safeText(APIResponse resp) {
        try { return resp.text(); } catch (Exception ex) { return null; }
    }

    private static String truncate(String s) {
        if (s == null) return null;
        return s.length() <= MAX_BODY_CHARS ? s : s.substring(0, MAX_BODY_CHARS);
    }

    static String brief(String s) {
        if (s == null) return "";
        String t = s.replaceAll("\\s+", " ").strip();
        return t.length() <= 300 ? t : t.substring(0, 297) + "...";
    }
}
