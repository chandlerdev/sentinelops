package com.sentinelops.service.logic;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class WebAttackChecksTest {

    private static WebAttackHttpClient.Result res(int status, Map<String, String> headers, String body) {
        Map<String, List<String>> h = headers.entrySet().stream()
                .collect(java.util.stream.Collectors.toMap(e -> e.getKey().toLowerCase(), e -> List.of(e.getValue())));
        return new WebAttackHttpClient.Result(status, h, body);
    }

    // ---- CORS ----

    @Test
    void reflectedOriginWithCredentialsIsVulnerable() throws Exception {
        WebAttackHttpClient http = mock(WebAttackHttpClient.class);
        when(http.send(anyString(), anyString(), any(), anyMap())).thenReturn(res(200,
                Map.of("Access-Control-Allow-Origin", "https://sentinelops-cors-canary.invalid",
                        "Access-Control-Allow-Credentials", "true"), "{}"));

        var r = new WebAttackChecks(http).checkCors("GET", "https://app.example.com/api/items");

        assertEquals(WebAttackChecks.Verdict.VULNERABLE, r.verdict());
        assertEquals(com.sentinelops.entity.Severity.HIGH, r.severity());
    }

    @Test
    void allowlistedOriginIsNotVulnerable() throws Exception {
        WebAttackHttpClient http = mock(WebAttackHttpClient.class);
        when(http.send(anyString(), anyString(), any(), anyMap())).thenReturn(res(200,
                Map.of("Access-Control-Allow-Origin", "https://app.example.com"), "{}"));

        var r = new WebAttackChecks(http).checkCors("GET", "https://app.example.com/api/items");

        assertEquals(WebAttackChecks.Verdict.NOT_VULNERABLE, r.verdict());
    }

    // ---- Clickjacking ----

    @Test
    void missingFrameProtectionIsVulnerable() throws Exception {
        WebAttackHttpClient http = mock(WebAttackHttpClient.class);
        when(http.send(anyString(), anyString(), any(), anyMap())).thenReturn(res(200, Map.of(), "<html></html>"));

        var r = new WebAttackChecks(http).checkClickjacking("https://app.example.com/account");

        assertEquals(WebAttackChecks.Verdict.VULNERABLE, r.verdict());
    }

    @Test
    void xFrameOptionsDenyIsNotVulnerable() throws Exception {
        WebAttackHttpClient http = mock(WebAttackHttpClient.class);
        when(http.send(anyString(), anyString(), any(), anyMap())).thenReturn(res(200,
                Map.of("X-Frame-Options", "DENY"), "<html></html>"));

        var r = new WebAttackChecks(http).checkClickjacking("https://app.example.com/account");

        assertEquals(WebAttackChecks.Verdict.NOT_VULNERABLE, r.verdict());
    }

    // ---- Open redirect ----

    @Test
    void redirectingToTheSuppliedExternalHostIsVulnerable() throws Exception {
        WebAttackHttpClient http = mock(WebAttackHttpClient.class);
        when(http.send(anyString(), anyString(), any(), anyMap())).thenReturn(res(302,
                Map.of("Location", "https://evil.example.net/phish"), null));

        var r = new WebAttackChecks(http).checkOpenRedirect("https://app.example.com/login", "next",
                "https://evil.example.net/phish");

        assertEquals(WebAttackChecks.Verdict.VULNERABLE, r.verdict());
    }

    @Test
    void aNonRedirectResponseNeedsManualReview() throws Exception {
        WebAttackHttpClient http = mock(WebAttackHttpClient.class);
        when(http.send(anyString(), anyString(), any(), anyMap())).thenReturn(res(200, Map.of(), "<html></html>"));

        var r = new WebAttackChecks(http).checkOpenRedirect("https://app.example.com/login", "next",
                "https://evil.example.net/phish");

        assertEquals(WebAttackChecks.Verdict.NEEDS_MANUAL_REVIEW, r.verdict());
    }

    @Test
    void noParamConfiguredNeedsManualReviewWithoutCallingHttp() throws Exception {
        WebAttackHttpClient http = mock(WebAttackHttpClient.class);

        var r = new WebAttackChecks(http).checkOpenRedirect("https://app.example.com/login", null, null);

        assertEquals(WebAttackChecks.Verdict.NEEDS_MANUAL_REVIEW, r.verdict());
        verifyNoInteractions(http);
    }

    // ---- Forwarded-host trust ----

    @Test
    void reflectedForwardedHostInBodyIsVulnerable() throws Exception {
        WebAttackHttpClient http = mock(WebAttackHttpClient.class);
        when(http.send(anyString(), anyString(), any(), eq(Map.of()))).thenReturn(res(200, Map.of(), "baseline"));
        when(http.send(anyString(), anyString(), any(), argThat(m -> m != null && m.containsKey("X-Forwarded-Host"))))
                .thenReturn(res(200, Map.of(), "reset link: https://sentinelops-forwarded-host-canary.invalid/reset"));

        var r = new WebAttackChecks(http).checkForwardedHostTrust("https://app.example.com/password-reset");

        assertEquals(WebAttackChecks.Verdict.VULNERABLE, r.verdict());
    }

    @Test
    void unaffectedResponseIsNotVulnerable() throws Exception {
        WebAttackHttpClient http = mock(WebAttackHttpClient.class);
        when(http.send(anyString(), anyString(), any(), anyMap())).thenReturn(res(200, Map.of(), "baseline"));

        var r = new WebAttackChecks(http).checkForwardedHostTrust("https://app.example.com/password-reset");

        assertEquals(WebAttackChecks.Verdict.NOT_VULNERABLE, r.verdict());
    }

    // ---- SSTI ----

    @Test
    void anEvaluatedTemplateExpressionIsVulnerable() throws Exception {
        WebAttackHttpClient http = mock(WebAttackHttpClient.class);
        when(http.send(anyString(), anyString(), contains("{{7*111}}"), anyMap()))
                .thenReturn(res(200, Map.of(), "Your note: 777"));
        when(http.send(anyString(), anyString(), argThat(b -> b == null || !b.contains("{{7*111}}")), anyMap()))
                .thenReturn(res(200, Map.of(), "Your note: ok"));

        var r = new WebAttackChecks(http).checkSsti("POST", "https://app.example.com/reservations",
                "{\"note\":\"hi\"}", "note", "BODY");

        assertEquals(WebAttackChecks.Verdict.VULNERABLE, r.verdict());
        assertEquals(com.sentinelops.entity.Severity.CRITICAL, r.severity());
    }

    @Test
    void aLiteralEchoOfThePayloadIsNotVulnerable() throws Exception {
        WebAttackHttpClient http = mock(WebAttackHttpClient.class);
        when(http.send(anyString(), anyString(), any(), anyMap())).thenReturn(res(200, Map.of(), "Your note: {{7*111}}"));

        var r = new WebAttackChecks(http).checkSsti("POST", "https://app.example.com/reservations",
                "{\"note\":\"hi\"}", "note", "BODY");

        assertEquals(WebAttackChecks.Verdict.NOT_VULNERABLE, r.verdict());
    }

    // ---- CRLF injection ----

    @Test
    void anInjectedResponseHeaderIsVulnerable() throws Exception {
        WebAttackHttpClient http = mock(WebAttackHttpClient.class);
        when(http.send(anyString(), anyString(), any(), anyMap())).thenReturn(res(200,
                Map.of("X-Sentinelops-Crlf-Probe", "injected"), "ok"));

        var r = new WebAttackChecks(http).checkCrlfInjection("GET", "https://app.example.com/redirect",
                null, "next", "QUERY");

        assertEquals(WebAttackChecks.Verdict.VULNERABLE, r.verdict());
    }

    @Test
    void noInjectedHeaderIsNotVulnerable() throws Exception {
        WebAttackHttpClient http = mock(WebAttackHttpClient.class);
        when(http.send(anyString(), anyString(), any(), anyMap())).thenReturn(res(200, Map.of(), "ok"));

        var r = new WebAttackChecks(http).checkCrlfInjection("GET", "https://app.example.com/redirect",
                null, "next", "QUERY");

        assertEquals(WebAttackChecks.Verdict.NOT_VULNERABLE, r.verdict());
    }

    // ---- SSRF (best-effort) ----

    @Test
    void anAcceptedCalloutUrlNeedsManualReview() throws Exception {
        WebAttackHttpClient http = mock(WebAttackHttpClient.class);
        when(http.send(anyString(), anyString(), any(), anyMap())).thenReturn(res(200, Map.of(), "{}"));

        var r = new WebAttackChecks(http).checkSsrf("POST", "https://app.example.com/admin/menu/items/22/image-url",
                "{}", "image_url", "BODY", "https://attacker-canary.example.net/hit");

        assertEquals(WebAttackChecks.Verdict.NEEDS_MANUAL_REVIEW, r.verdict());
    }

    @Test
    void aRejectedCalloutUrlIsNotVulnerable() throws Exception {
        WebAttackHttpClient http = mock(WebAttackHttpClient.class);
        when(http.send(anyString(), anyString(), any(), anyMap())).thenReturn(res(400, Map.of(), "invalid url"));

        var r = new WebAttackChecks(http).checkSsrf("POST", "https://app.example.com/admin/menu/items/22/image-url",
                "{}", "image_url", "BODY", "https://attacker-canary.example.net/hit");

        assertEquals(WebAttackChecks.Verdict.NOT_VULNERABLE, r.verdict());
    }

    // ---- Token binding ----

    @Test
    void aSecondaryTokenAloneGrantingAccessIsVulnerable() throws Exception {
        WebAttackHttpClient http = mock(WebAttackHttpClient.class);
        when(http.send(anyString(), anyString(), any(), eq(Map.of("X-Cart-Token", "cart_abc123"))))
                .thenReturn(res(200, Map.of(), "{\"id\":938}"));

        var r = new WebAttackChecks(http).checkTokenBinding("GET", "https://app.example.com/api/v1/cart",
                "X-Cart-Token", "cart_abc123");

        assertEquals(WebAttackChecks.Verdict.VULNERABLE, r.verdict());
        assertEquals(com.sentinelops.entity.Severity.HIGH, r.severity());
    }

    @Test
    void aRejectedSecondaryTokenIsNotVulnerable() throws Exception {
        WebAttackHttpClient http = mock(WebAttackHttpClient.class);
        when(http.send(anyString(), anyString(), any(), anyMap())).thenReturn(res(401, Map.of(), "unauthorized"));

        var r = new WebAttackChecks(http).checkTokenBinding("GET", "https://app.example.com/api/v1/cart",
                "X-Cart-Token", "cart_abc123");

        assertEquals(WebAttackChecks.Verdict.NOT_VULNERABLE, r.verdict());
    }
}
