package com.sentinelops.service;

import com.sentinelops.config.AppProperties;
import com.sentinelops.entity.*;
import com.sentinelops.repository.*;
import com.sentinelops.service.logic.LoginFlowRunner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.security.access.AccessDeniedException;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

/**
 * A recon crawl never sends an attack payload, so it only needs the basic WEB gate (plus "allow
 * authenticated" when a stored identity is used to log in before crawling) — never the stricter
 * active/authenticated/global-switch gate the intrusive logic-test probes require.
 */
class ReconCrawlServiceTest {

    private TestIdentityService identityService(Target t, TestIdentityRepository idRepo,
                                                 AuthorizationGateService gate) {
        var targets = mock(TargetRepository.class);
        when(targets.findById(t.getId())).thenReturn(Optional.of(t));
        AppProperties p = new AppProperties();
        p.getSecurity().setSecretKey(java.util.Base64.getEncoder().encodeToString(new byte[32]));
        return new TestIdentityService(idRepo, targets, mock(AccessService.class), gate, mock(LoginFlowRunner.class),
                mock(AuditService.class), p);
    }

    private ReconCrawlService service(TestIdentityService identityLookup, AuthorizationGateService gate,
                                      ReconCrawlRepository crawls) {
        return new ReconCrawlService(crawls, mock(DiscoveredPageRepository.class),
                mock(DiscoveredEndpointRepository.class), identityLookup, gate, mock(AuditService.class),
                mock(AccessService.class));
    }

    @Test
    void startIsRefusedWhenTheGateDenies() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        var gate = mock(AuthorizationGateService.class);
        when(gate.evaluate(eq("e1"), eq("t1"), eq(ScanCategory.WEB), any(Instant.class)))
                .thenReturn(deny("No signed authorization covers this target."));
        var identityLookup = identityService(t, mock(TestIdentityRepository.class), gate);
        var crawls = mock(ReconCrawlRepository.class);
        var svc = service(identityLookup, gate, crawls);

        assertThrows(AccessDeniedException.class, () -> svc.start("e1", "t1", null, "tess@x.com"));
        verifyNoInteractions(crawls);
    }

    @Test
    void startWithAnIdentityIsRefusedWhenAuthorizationDoesNotAllowAuthenticatedTesting() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        var identity = new TestIdentity("i1", "t1", "User A", "https://app.example.com/login", "email", "password",
                "u", new com.sentinelops.util.SecretBox(java.util.Base64.getEncoder().encodeToString(new byte[32]))
                .encrypt("pw"), "token", SessionType.HEADER_BEARER, null, null, "POST", null, null, null, null, "tess");
        var idRepo = mock(TestIdentityRepository.class);
        when(idRepo.findById("i1")).thenReturn(Optional.of(identity));
        Authorization auth = mock(Authorization.class);
        when(auth.isAllowAuthenticated()).thenReturn(false);
        var gate = mock(AuthorizationGateService.class);
        when(gate.evaluate(eq("e1"), eq("t1"), eq(ScanCategory.WEB), any(Instant.class)))
                .thenReturn(allowed(auth, t));
        var identityLookup = identityService(t, idRepo, gate);
        var crawls = mock(ReconCrawlRepository.class);
        var svc = service(identityLookup, gate, crawls);

        assertThrows(AccessDeniedException.class, () -> svc.start("e1", "t1", "i1", "tess@x.com"));
        verifyNoInteractions(crawls);
    }

    @Test
    void startWithoutAnIdentityOnlyNeedsTheBasicGateNotAuthenticatedPermission() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        Authorization auth = mock(Authorization.class); // allowAuthenticated defaults to false on the mock
        var gate = mock(AuthorizationGateService.class);
        when(gate.evaluate(eq("e1"), eq("t1"), eq(ScanCategory.WEB), any(Instant.class)))
                .thenReturn(allowed(auth, t));
        var identityLookup = identityService(t, mock(TestIdentityRepository.class), gate);
        var crawls = mock(ReconCrawlRepository.class);
        when(crawls.save(any())).thenAnswer(i -> i.getArgument(0));
        var svc = service(identityLookup, gate, crawls);

        var view = svc.start("e1", "t1", null, "tess@x.com");
        assertEquals(ReconStatus.QUEUED, view.status());
        assertNull(view.identityId());
        verify(crawls).save(any());
    }

    @Test
    void aRangeCannotBeCrawled() {
        Target t = new Target("t1", "e1", TargetKind.CIDR, "203.0.113.0/28", "tess");
        var gate = mock(AuthorizationGateService.class);
        var identityLookup = identityService(t, mock(TestIdentityRepository.class), gate);
        var svc = service(identityLookup, gate, mock(ReconCrawlRepository.class));

        assertThrows(IllegalArgumentException.class, () -> svc.start("e1", "t1", null, "tess@x.com"));
        verifyNoInteractions(gate);
    }

    // ---- "watch it live" frame serving (see LiveFrameReader) ----

    @Test
    void liveFrameReadsTheCurrentJpegWhileTheCrawlIsRunning(@TempDir Path dir) throws Exception {
        Files.write(dir.resolve("live.jpg"), new byte[] { 1, 2, 3 });
        ReconCrawl c = new ReconCrawl("c1", "e1", "t1", null, "tess");
        c.setStatus(ReconStatus.RUNNING);
        c.setWorkDir(dir.toString());
        var crawls = mock(ReconCrawlRepository.class);
        when(crawls.findById("c1")).thenReturn(Optional.of(c));
        var svc = service(mock(TestIdentityService.class), mock(AuthorizationGateService.class), crawls);

        assertArrayEquals(new byte[] { 1, 2, 3 }, svc.liveFrame("c1"));
    }

    @Test
    void liveFrameIsNullOnceTheCrawlHasLeftRunningEvenIfTheOldFrameIsStillOnDisk(@TempDir Path dir) throws Exception {
        Files.write(dir.resolve("live.jpg"), new byte[] { 1, 2, 3 });
        ReconCrawl c = new ReconCrawl("c1", "e1", "t1", null, "tess");
        c.setStatus(ReconStatus.SUCCEEDED);
        c.setWorkDir(dir.toString());
        var crawls = mock(ReconCrawlRepository.class);
        when(crawls.findById("c1")).thenReturn(Optional.of(c));
        var svc = service(mock(TestIdentityService.class), mock(AuthorizationGateService.class), crawls);

        assertNull(svc.liveFrame("c1"));
    }

    @Test
    void liveFrameIsNullWhenRunningButNoFrameHasLandedYet(@TempDir Path dir) {
        ReconCrawl c = new ReconCrawl("c1", "e1", "t1", null, "tess");
        c.setStatus(ReconStatus.RUNNING);
        c.setWorkDir(dir.toString());
        var crawls = mock(ReconCrawlRepository.class);
        when(crawls.findById("c1")).thenReturn(Optional.of(c));
        var svc = service(mock(TestIdentityService.class), mock(AuthorizationGateService.class), crawls);

        assertNull(svc.liveFrame("c1"));
    }

    // ---- helpers ----

    private static AuthorizationGateService.GateResult deny(String reason) {
        return new AuthorizationGateService.GateResult(false, reason, null, null, List.of());
    }

    private static AuthorizationGateService.GateResult allowed(Authorization a, Target t) {
        return new AuthorizationGateService.GateResult(true, null, a, t, List.of("93.184.216.34"));
    }
}
