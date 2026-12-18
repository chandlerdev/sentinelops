package com.sentinelops.service.logic;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** OPTIONS is the only request ever sent here - no POST/PUT/DELETE is ever fired by this check. */
class MethodDiscoveryChecksTest {

    @Test
    void anAllowHeaderWithOnlyTheKnownMethodIsNotVulnerable() throws Exception {
        MethodDiscoveryHttpClient http = mock(MethodDiscoveryHttpClient.class);
        when(http.options("https://app.example.com/api/items/23"))
                .thenReturn(new MethodDiscoveryHttpClient.Result(204, "GET, HEAD, OPTIONS"));

        var r = new MethodDiscoveryChecks(http).checkSupportedMethods("https://app.example.com/api/items/23", "GET");

        assertEquals(MethodDiscoveryChecks.Verdict.NOT_VULNERABLE, r.verdict());
    }

    @Test
    void anAllowHeaderDeclaringPutBeyondTheKnownGetNeedsManualReview() throws Exception {
        MethodDiscoveryHttpClient http = mock(MethodDiscoveryHttpClient.class);
        when(http.options("https://app.example.com/api/items/23"))
                .thenReturn(new MethodDiscoveryHttpClient.Result(204, "GET, PUT, DELETE, OPTIONS"));

        var r = new MethodDiscoveryChecks(http).checkSupportedMethods("https://app.example.com/api/items/23", "GET");

        assertEquals(MethodDiscoveryChecks.Verdict.NEEDS_MANUAL_REVIEW, r.verdict());
        assertTrue(r.description().contains("PUT"));
        assertTrue(r.description().contains("DELETE"));
    }

    @Test
    void noAllowHeaderIsNotVulnerableButSaysSo() throws Exception {
        MethodDiscoveryHttpClient http = mock(MethodDiscoveryHttpClient.class);
        when(http.options(anyString())).thenReturn(new MethodDiscoveryHttpClient.Result(404, null));

        var r = new MethodDiscoveryChecks(http).checkSupportedMethods("https://app.example.com/api/items/23", "GET");

        assertEquals(MethodDiscoveryChecks.Verdict.NOT_VULNERABLE, r.verdict());
        assertTrue(r.description().contains("did not return an Allow header"));
    }

    @Test
    void aFailedRequestNeedsManualReviewAndNeverSendsAnythingElse() throws Exception {
        MethodDiscoveryHttpClient http = mock(MethodDiscoveryHttpClient.class);
        when(http.options(anyString())).thenThrow(new java.net.ConnectException("refused"));

        var r = new MethodDiscoveryChecks(http).checkSupportedMethods("https://app.example.com/api/items/23", "GET");

        assertEquals(MethodDiscoveryChecks.Verdict.NEEDS_MANUAL_REVIEW, r.verdict());
        verify(http, times(1)).options(anyString());
        verifyNoMoreInteractions(http);
    }

    @Test
    void blankUrlNeedsManualReviewWithoutCallingHttp() throws Exception {
        MethodDiscoveryHttpClient http = mock(MethodDiscoveryHttpClient.class);

        var r = new MethodDiscoveryChecks(http).checkSupportedMethods("", "GET");

        assertEquals(MethodDiscoveryChecks.Verdict.NEEDS_MANUAL_REVIEW, r.verdict());
        verifyNoInteractions(http);
    }
}
