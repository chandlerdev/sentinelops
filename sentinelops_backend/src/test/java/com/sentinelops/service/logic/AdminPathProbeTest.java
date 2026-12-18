package com.sentinelops.service.logic;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class AdminPathProbeTest {

    @Test
    void aProtectedCommonPathIsReportedAsFoundAndProtected() throws Exception {
        AdminPathHttpClient http = mock(AdminPathHttpClient.class);
        when(http.get(anyString())).thenReturn(new AdminPathHttpClient.Response(404, null, ""));
        when(http.get(eq("https://app.example.com/admin")))
                .thenReturn(new AdminPathHttpClient.Response(401, null, "nope"));

        var probe = new AdminPathProbe(http);
        var found = probe.probe("https://app.example.com");

        assertEquals(1, found.size());
        assertEquals("https://app.example.com/admin", found.get(0).url());
        assertEquals(401, found.get(0).status());
    }

    @Test
    void aSpaThatReturns200ForEveryUnknownPathSuppressesFalsePositives() throws Exception {
        AdminPathHttpClient http = mock(AdminPathHttpClient.class);
        when(http.get(anyString())).thenReturn(new AdminPathHttpClient.Response(200, null, "<html>app shell</html>"));

        var probe = new AdminPathProbe(http);
        var found = probe.probe("https://app.example.com");

        assertTrue(found.isEmpty(), "every candidate matched the deliberately-bogus baseline path, so nothing should be reported");
    }

    @Test
    void aDistinctPageIsStillReportedEvenWhenItsStatusMatchesTheCatchAllBaseline() throws Exception {
        AdminPathHttpClient http = mock(AdminPathHttpClient.class);
        when(http.get(anyString())).thenReturn(new AdminPathHttpClient.Response(200, null, "<html>app shell</html>"));
        when(http.get(eq("https://app.example.com/admin")))
                .thenReturn(new AdminPathHttpClient.Response(200, null, "<html>Admin Login</html>"));

        var probe = new AdminPathProbe(http);
        var found = probe.probe("https://app.example.com");

        assertEquals(1, found.size());
        assertEquals("https://app.example.com/admin", found.get(0).url());
    }

    @Test
    void aRedirectingPathIsReportedWithItsLocation() throws Exception {
        AdminPathHttpClient http = mock(AdminPathHttpClient.class);
        when(http.get(anyString())).thenReturn(new AdminPathHttpClient.Response(404, null, ""));
        when(http.get(eq("https://app.example.com/wp-admin")))
                .thenReturn(new AdminPathHttpClient.Response(302, "/wp-login.php", ""));

        var probe = new AdminPathProbe(http);
        var found = probe.probe("https://app.example.com");

        assertEquals(1, found.size());
        assertTrue(found.get(0).note().contains("/wp-login.php"));
    }

    @Test
    void everythingIs404MeansNothingFound() throws Exception {
        AdminPathHttpClient http = mock(AdminPathHttpClient.class);
        when(http.get(anyString())).thenReturn(new AdminPathHttpClient.Response(404, null, ""));

        var probe = new AdminPathProbe(http);
        var found = probe.probe("https://app.example.com");

        assertTrue(found.isEmpty());
    }

    @Test
    void noOriginFindsNothingWithoutSendingAnyRequest() throws Exception {
        AdminPathHttpClient http = mock(AdminPathHttpClient.class);
        var probe = new AdminPathProbe(http);

        assertTrue(probe.probe(null).isEmpty());
        assertTrue(probe.probe("").isEmpty());
        verifyNoInteractions(http);
    }
}
