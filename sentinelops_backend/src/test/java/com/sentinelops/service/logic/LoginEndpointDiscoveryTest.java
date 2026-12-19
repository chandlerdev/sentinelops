package com.sentinelops.service.logic;

import com.sentinelops.entity.Target;
import com.sentinelops.entity.TargetKind;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class LoginEndpointDiscoveryTest {

    private static Target target(String baseUrl) {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        t.setBaseUrl(baseUrl);
        return t;
    }

    @Test
    void a401OnAFirstCandidatePathIsAPlausibleEndpoint() throws Exception {
        LoginHttpClient http = mock(LoginHttpClient.class);
        when(http.post(anyString(), anyString())).thenReturn(new LoginHttpClient.Response(404, Map.of(), ""));
        when(http.post(eq("https://app.example.com/api/login"), anyString()))
                .thenReturn(new LoginHttpClient.Response(401, Map.of(), "{\"error\":\"invalid credentials\"}"));

        var discovery = new LoginEndpointDiscovery(http);
        var result = discovery.discover(target("https://app.example.com"));

        assertTrue(result.endpointFound());
        assertFalse(result.bogusCredsAccepted());
        assertEquals("https://app.example.com/api/login", result.loginUrl());
        assertEquals("email", result.usernameField());
    }

    @Test
    void a2xxOnABogusCredentialPairIsFlaggedAndStopsImmediately() throws Exception {
        LoginHttpClient http = mock(LoginHttpClient.class);
        when(http.post(anyString(), anyString())).thenReturn(new LoginHttpClient.Response(200, Map.of(), "{\"token\":\"abc\"}"));

        var discovery = new LoginEndpointDiscovery(http);
        var result = discovery.discover(target("https://app.example.com"));

        assertTrue(result.bogusCredsAccepted());
        assertTrue(result.endpointFound());
        verify(http, times(1)).post(anyString(), anyString());
    }

    @Test
    void everythingIs404MeansNoEndpointFound() throws Exception {
        LoginHttpClient http = mock(LoginHttpClient.class);
        when(http.post(anyString(), anyString())).thenReturn(new LoginHttpClient.Response(404, Map.of(), ""));

        var discovery = new LoginEndpointDiscovery(http);
        var result = discovery.discover(target("https://app.example.com"));

        assertFalse(result.endpointFound());
        assertFalse(result.bogusCredsAccepted());
    }

    @Test
    void noBaseUrlIsNotFoundWithoutSendingAnyRequest() throws Exception {
        LoginHttpClient http = mock(LoginHttpClient.class);
        var discovery = new LoginEndpointDiscovery(http);

        var result = discovery.discover(target(null));

        assertFalse(result.endpointFound());
        verifyNoInteractions(http);
    }

    /** Regression: a real engagement target returned HTTP 401 for EVERY /api/* path, real or completely
     *  made up. The old "first 401 wins" heuristic latched onto the very first common-path guess and
     *  wasted the whole credential crack on a URL that was never the real login endpoint. */
    @Test
    void aBlanket401OnEveryPathIsReportedAsNotFoundRatherThanGuessedWrong() throws Exception {
        LoginHttpClient http = mock(LoginHttpClient.class);
        when(http.post(anyString(), anyString())).thenReturn(new LoginHttpClient.Response(401, Map.of(), ""));

        var discovery = new LoginEndpointDiscovery(http);
        var result = discovery.discover(target("https://app.example.com"));

        assertFalse(result.endpointFound());
        assertFalse(result.bogusCredsAccepted());
        assertTrue(result.detail().contains("uniform response"), result.detail());
    }

    /** A handful of paths sharing a status (e.g. two or three genuinely protected routes) is normal signal,
     *  not a blanket response - only a broad, many-path pattern should be treated as unreliable. */
    @Test
    void aFewPathsSharingTheSameStatusIsStillTrustedAsAFind() throws Exception {
        LoginHttpClient http = mock(LoginHttpClient.class);
        when(http.post(anyString(), anyString())).thenReturn(new LoginHttpClient.Response(404, Map.of(), ""));
        when(http.post(eq("https://app.example.com/api/login"), anyString()))
                .thenReturn(new LoginHttpClient.Response(401, Map.of(), ""));
        when(http.post(eq("https://app.example.com/login"), anyString()))
                .thenReturn(new LoginHttpClient.Response(401, Map.of(), ""));

        var discovery = new LoginEndpointDiscovery(http);
        var result = discovery.discover(target("https://app.example.com"));

        assertTrue(result.endpointFound());
        assertEquals("https://app.example.com/api/login", result.loginUrl());
    }

    @Test
    void aSegmentedAuthPathLikeCustomerLoginIsAKnownCandidate() throws Exception {
        LoginHttpClient http = mock(LoginHttpClient.class);
        when(http.post(anyString(), anyString())).thenReturn(new LoginHttpClient.Response(404, Map.of(), ""));
        when(http.post(eq("https://app.example.com/api/v1/auth/customer/login"), anyString()))
                .thenReturn(new LoginHttpClient.Response(401, Map.of(), ""));

        var discovery = new LoginEndpointDiscovery(http);
        var result = discovery.discover(target("https://app.example.com"));

        assertTrue(result.endpointFound());
        assertEquals("https://app.example.com/api/v1/auth/customer/login", result.loginUrl());
    }
}
