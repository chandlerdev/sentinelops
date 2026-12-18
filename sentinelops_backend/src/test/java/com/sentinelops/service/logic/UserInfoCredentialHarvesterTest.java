package com.sentinelops.service.logic;

import com.sentinelops.entity.DiscoveredEndpoint;
import com.sentinelops.repository.DiscoveredEndpointRepository;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class UserInfoCredentialHarvesterTest {

    private static DiscoveredEndpoint endpoint(String method, String url) {
        return new DiscoveredEndpoint("ep-" + url.hashCode(), "crawl1", "t1", method, url,
                null, null, null, 200, "application/json", null, false, null);
    }

    @Test
    void findsAnEmailFromAMatchingEndpointsBody() throws Exception {
        var repo = mock(DiscoveredEndpointRepository.class);
        when(repo.findByTargetIdOrderByDiscoveredAtDesc("t1")).thenReturn(
                List.of(endpoint("GET", "https://app.example.com/api/user/profile")));
        var http = mock(AdminPathHttpClient.class);
        when(http.get("https://app.example.com/api/user/profile")).thenReturn(
                new AdminPathHttpClient.Response(200, null, "{\"name\":\"Jane\",\"email\":\"jane.doe@example.com\"}"));

        var harvester = new UserInfoCredentialHarvester(repo, http);
        var result = harvester.harvest("t1");

        assertEquals(List.of("jane.doe@example.com"), result.emails());
        assertNull(result.pairedEmail());
        assertNull(result.pairedPassword());
    }

    @Test
    void findsAPairedEmailAndPasswordTogether() throws Exception {
        var repo = mock(DiscoveredEndpointRepository.class);
        when(repo.findByTargetIdOrderByDiscoveredAtDesc("t1")).thenReturn(
                List.of(endpoint("GET", "https://app.example.com/api/account/me")));
        var http = mock(AdminPathHttpClient.class);
        when(http.get("https://app.example.com/api/account/me")).thenReturn(new AdminPathHttpClient.Response(
                200, null, "{\"email\":\"leaked@example.com\",\"password\":\"Hunter2!\"}"));

        var harvester = new UserInfoCredentialHarvester(repo, http);
        var result = harvester.harvest("t1");

        assertEquals("leaked@example.com", result.pairedEmail());
        assertEquals("Hunter2!", result.pairedPassword());
        assertTrue(result.emails().contains("leaked@example.com"));
    }

    @Test
    void ignoresEndpointsThatDontLookLikeUserInfoUrls() throws Exception {
        var repo = mock(DiscoveredEndpointRepository.class);
        when(repo.findByTargetIdOrderByDiscoveredAtDesc("t1")).thenReturn(
                List.of(endpoint("GET", "https://app.example.com/api/products/list")));
        var http = mock(AdminPathHttpClient.class);

        var harvester = new UserInfoCredentialHarvester(repo, http);
        var result = harvester.harvest("t1");

        assertTrue(result.emails().isEmpty());
        assertNull(result.pairedEmail());
        verifyNoInteractions(http);
    }

    @Test
    void ignoresNonGetEndpointsEvenWithAMatchingPath() throws Exception {
        var repo = mock(DiscoveredEndpointRepository.class);
        when(repo.findByTargetIdOrderByDiscoveredAtDesc("t1")).thenReturn(
                List.of(endpoint("POST", "https://app.example.com/api/user/profile")));
        var http = mock(AdminPathHttpClient.class);

        var harvester = new UserInfoCredentialHarvester(repo, http);
        var result = harvester.harvest("t1");

        assertTrue(result.emails().isEmpty());
        verifyNoInteractions(http);
    }

    @Test
    void capsTheNumberOfCandidatesProbed() throws Exception {
        var repo = mock(DiscoveredEndpointRepository.class);
        List<DiscoveredEndpoint> many = new ArrayList<>();
        for (int i = 0; i < 25; i++) {
            many.add(endpoint("GET", "https://app.example.com/api/user/" + i + "/profile"));
        }
        when(repo.findByTargetIdOrderByDiscoveredAtDesc("t1")).thenReturn(many);
        var http = mock(AdminPathHttpClient.class);
        when(http.get(anyString())).thenReturn(new AdminPathHttpClient.Response(200, null, "{}"));

        var harvester = new UserInfoCredentialHarvester(repo, http);
        harvester.harvest("t1");

        verify(http, times(10)).get(anyString());
    }

    @Test
    void noMatchingEndpointsSendsNoHttpCallsAtAll() throws Exception {
        var repo = mock(DiscoveredEndpointRepository.class);
        when(repo.findByTargetIdOrderByDiscoveredAtDesc("t1")).thenReturn(List.of());
        var http = mock(AdminPathHttpClient.class);

        var harvester = new UserInfoCredentialHarvester(repo, http);
        var result = harvester.harvest("t1");

        assertTrue(result.emails().isEmpty());
        assertNull(result.pairedEmail());
        assertNull(result.pairedPassword());
        verifyNoInteractions(http);
    }

    @Test
    void anHttpExceptionOnOneCandidateDoesNotAbortTheRest() throws Exception {
        var repo = mock(DiscoveredEndpointRepository.class);
        when(repo.findByTargetIdOrderByDiscoveredAtDesc("t1")).thenReturn(List.of(
                endpoint("GET", "https://app.example.com/api/user/broken"),
                endpoint("GET", "https://app.example.com/api/user/profile")));
        var http = mock(AdminPathHttpClient.class);
        when(http.get("https://app.example.com/api/user/broken")).thenThrow(new RuntimeException("connection refused"));
        when(http.get("https://app.example.com/api/user/profile")).thenReturn(
                new AdminPathHttpClient.Response(200, null, "{\"email\":\"ok@example.com\"}"));

        var harvester = new UserInfoCredentialHarvester(repo, http);
        var result = harvester.harvest("t1");

        assertEquals(List.of("ok@example.com"), result.emails());
    }
}
