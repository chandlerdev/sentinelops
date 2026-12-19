package com.sentinelops.service;

import com.sentinelops.config.AppProperties;
import com.sentinelops.entity.*;
import com.sentinelops.repository.TargetRepository;
import com.sentinelops.repository.TestIdentityRepository;
import com.sentinelops.repository.WebAttackProbeRepository;
import com.sentinelops.service.logic.LoginFlowRunner;
import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class WebAttackProbeServiceTest {

    private static final String KEY = Base64.getEncoder().encodeToString(new byte[32]);

    private WebAttackProbeService service(Target t) {
        var targets = mock(TargetRepository.class);
        when(targets.findById(t.getId())).thenReturn(Optional.of(t));
        var identityRepo = mock(TestIdentityRepository.class);
        AppProperties p = new AppProperties();
        p.getSecurity().setSecretKey(KEY);
        var identityService = new TestIdentityService(identityRepo, targets, mock(AccessService.class),
                mock(AuthorizationGateService.class), mock(LoginFlowRunner.class), mock(AuditService.class), p);
        return new WebAttackProbeService(mock(WebAttackProbeRepository.class), identityService, mock(AuditService.class));
    }

    @Test
    void acceptsAWellFormedCorsProbe() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        var svc = service(t);
        var view = svc.create("e1", "t1", "Cors check", "CORS", "https://app.example.com/api/items", "GET",
                null, null, null, null, "tess");
        assertEquals("CORS", view.checkType());
        assertEquals("GET", view.httpMethod());
    }

    @Test
    void defaultsHttpMethodToGet() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        var svc = service(t);
        var view = svc.create("e1", "t1", "Clickjacking check", "CLICKJACKING", "https://app.example.com/account",
                null, null, null, null, null, "tess");
        assertEquals("GET", view.httpMethod());
    }

    @Test
    void theLabelMustMatchTheAllowedPattern() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        var svc = service(t);
        assertThrows(IllegalArgumentException.class, () -> svc.create("e1", "t1", "bad/label!", "CORS",
                "https://app.example.com/api/items", "GET", null, null, null, null, "tess"));
    }

    @Test
    void theCheckTypeMustBeKnown() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        var svc = service(t);
        assertThrows(IllegalArgumentException.class, () -> svc.create("e1", "t1", "L", "NOT_A_REAL_CHECK",
                "https://app.example.com/api/items", "GET", null, null, null, null, "tess"));
    }

    @Test
    void theUrlMustStayOnTheTargetsOwnHost() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        var svc = service(t);
        assertThrows(IllegalArgumentException.class, () -> svc.create("e1", "t1", "L", "CORS",
                "https://evil.example.org/api/items", "GET", null, null, null, null, "tess"));
    }

    @Test
    void theHttpMethodMustBeKnown() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        var svc = service(t);
        assertThrows(IllegalArgumentException.class, () -> svc.create("e1", "t1", "L", "CORS",
                "https://app.example.com/api/items", "PATCH", null, null, null, null, "tess"));
    }

    @Test
    void theTargetLocationMustBeKnown() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        var svc = service(t);
        assertThrows(IllegalArgumentException.class, () -> svc.create("e1", "t1", "L", "SSTI",
                "https://app.example.com/reservations", "POST", "{}", "note", "NOWHERE", null, "tess"));
    }

    @Test
    void aRangeCannotHoldAWebAttackProbe() {
        Target t = new Target("t1", "e1", TargetKind.CIDR, "203.0.113.0/28", "tess");
        var svc = service(t);
        assertThrows(IllegalArgumentException.class, () -> svc.create("e1", "t1", "L", "CORS",
                "https://app.example.com/api/items", "GET", null, null, null, null, "tess"));
    }
}
