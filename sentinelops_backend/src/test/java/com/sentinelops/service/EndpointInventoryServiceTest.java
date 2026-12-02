package com.sentinelops.service;

import com.sentinelops.config.AppProperties;
import com.sentinelops.entity.*;
import com.sentinelops.repository.DiscoveredEndpointRepository;
import com.sentinelops.repository.TargetRepository;
import com.sentinelops.repository.TestIdentityRepository;
import com.sentinelops.service.logic.LoginFlowRunner;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Base64;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** Task 3: wiring a resource-based endpoint to a pre-filled, auto-created IDOR probe (see EndpointInventoryService). */
class EndpointInventoryServiceTest {

    private static final String KEY = Base64.getEncoder().encodeToString(new byte[32]);

    private DiscoveredEndpoint endpointRow(boolean resourceBased, String ownerIdentityId, String method,
                                           String url, String pathParams) {
        DiscoveredEndpoint e = new DiscoveredEndpoint("ep1", "c1", "t1", method, url, null, null, null, 200,
                "application/json", null, true, null);
        e.setResourceBased(resourceBased);
        e.setOwnerIdentityId(ownerIdentityId);
        e.setPathParams(pathParams);
        return e;
    }

    private EndpointInventoryService service(DiscoveredEndpointRepository endpoints, Target t,
                                              IdorProbeService idorProbes, AuditService audit) {
        var targets = mock(TargetRepository.class);
        when(targets.findById(t.getId())).thenReturn(Optional.of(t));
        AppProperties p = new AppProperties();
        p.getSecurity().setSecretKey(KEY);
        var identityLookup = new TestIdentityService(mock(TestIdentityRepository.class), targets,
                mock(AccessService.class), mock(AuthorizationGateService.class), mock(LoginFlowRunner.class),
                mock(AuditService.class), p);
        return new EndpointInventoryService(endpoints, identityLookup, idorProbes, audit);
    }

    @Test
    void rejectsSuggestingAProbeForANonResourceBasedEndpoint() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "example.com", "tess");
        var endpoints = mock(DiscoveredEndpointRepository.class);
        var idorProbes = mock(IdorProbeService.class);
        var svc = service(endpoints, t, idorProbes, mock(AuditService.class));

        // The exact false-positive case: a session-scoped "my cart" endpoint, authenticated, but no id in the URL.
        DiscoveredEndpoint e = endpointRow(false, "idA", "GET", "https://example.com/api/v1/cart", null);
        when(endpoints.findById("ep1")).thenReturn(Optional.of(e));

        var ex = assertThrows(IllegalArgumentException.class,
                () -> svc.suggestIdorProbe("e1", "t1", "ep1", "idB", "456", "tess@x.com"));
        assertTrue(ex.getMessage().contains("resource-based"));
        verifyNoInteractions(idorProbes);
    }

    @Test
    void rejectsWhenNoOwnerIdentityWasRecorded() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "example.com", "tess");
        var endpoints = mock(DiscoveredEndpointRepository.class);
        var idorProbes = mock(IdorProbeService.class);
        var svc = service(endpoints, t, idorProbes, mock(AuditService.class));

        DiscoveredEndpoint e = endpointRow(true, null, "GET", "https://example.com/api/v1/orders/123", "id=123");
        when(endpoints.findById("ep1")).thenReturn(Optional.of(e));

        assertThrows(IllegalArgumentException.class,
                () -> svc.suggestIdorProbe("e1", "t1", "ep1", "idB", "456", "tess@x.com"));
        verifyNoInteractions(idorProbes);
    }

    @Test
    void rejectsNonGetEndpointsForNow() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "example.com", "tess");
        var endpoints = mock(DiscoveredEndpointRepository.class);
        var idorProbes = mock(IdorProbeService.class);
        var svc = service(endpoints, t, idorProbes, mock(AuditService.class));

        DiscoveredEndpoint e = endpointRow(true, "idA", "DELETE", "https://example.com/api/v1/orders/123", "id=123");
        when(endpoints.findById("ep1")).thenReturn(Optional.of(e));

        assertThrows(IllegalArgumentException.class,
                () -> svc.suggestIdorProbe("e1", "t1", "ep1", "idB", "456", "tess@x.com"));
        verifyNoInteractions(idorProbes);
    }

    @Test
    void buildsAndCreatesAProbeFromAResourceBasedEndpoint() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "example.com", "tess");
        var endpoints = mock(DiscoveredEndpointRepository.class);
        var idorProbes = mock(IdorProbeService.class);
        var audit = mock(AuditService.class);
        var svc = service(endpoints, t, idorProbes, audit);

        DiscoveredEndpoint e = endpointRow(true, "idA", "GET", "https://example.com/api/v1/orders/123", "id=123");
        when(endpoints.findById("ep1")).thenReturn(Optional.of(e));
        var probeView = new IdorProbeService.View("p1", "t1", "Auto-GET-ep1", "https://example.com/api/v1/orders/{id}",
                "GET", null, "idA", "123", "idB", "456", "tess@x.com", Instant.now());
        when(idorProbes.create(eq("e1"), eq("t1"), any(), eq("https://example.com/api/v1/orders/{id}"), eq("GET"),
                isNull(), eq("idA"), eq("123"), eq("idB"), eq("456"), eq("tess@x.com"))).thenReturn(probeView);

        var result = svc.suggestIdorProbe("e1", "t1", "ep1", "idB", "456", "tess@x.com");

        assertEquals("p1", result.probeId());
        assertEquals("https://example.com/api/v1/orders/{id}", result.urlTemplate());
        assertEquals("123", result.resourceIdA());
        assertEquals("idA", result.identityAId());
        assertEquals(IdorStatus.PENDING, e.getIdorStatus());
        verify(endpoints).save(e);
        verify(audit).record(eq("tess@x.com"), eq("inventory.idor_probe_suggested"), any(), any(), any());
    }
}
