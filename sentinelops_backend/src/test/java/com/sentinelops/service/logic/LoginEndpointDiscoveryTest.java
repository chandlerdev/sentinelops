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
}
