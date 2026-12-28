package com.sentinelops.service;

import com.sentinelops.config.AppProperties;
import com.sentinelops.entity.*;
import com.sentinelops.exception.NotFoundException;
import com.sentinelops.repository.BusinessFlowRunRepository;
import com.sentinelops.repository.TargetRepository;
import com.sentinelops.repository.TestIdentityRepository;
import com.sentinelops.service.logic.FlowStepValidator;
import com.sentinelops.service.logic.LoginFlowRunner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.security.access.AccessDeniedException;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

/**
 * A guided business flow places a real (sandboxed) order, so starting one needs the SAME intrusive gate
 * as the other state-changing logic-test probes (ACTIVE + authenticated + the global active-scanning
 * switch) - never just the plain WEB gate a read-only recon crawl uses - plus the rolling 24h run cap.
 */
class BusinessFlowRunServiceTest {

    private static final String KEY = Base64.getEncoder().encodeToString(new byte[32]);

    private TestIdentity identity(String targetId) {
        return new TestIdentity("i1", targetId, "User A", "https://app.example.com/login", "email", "password",
                "a@example.com", new com.sentinelops.util.SecretBox(KEY).encrypt("pw"), "token",
                SessionType.HEADER_BEARER, null, null, "POST", null, null, null, null, "tess");
    }

    private BusinessFlowRecipe recipe(String targetId) {
        return new BusinessFlowRecipe("r1", targetId, "Checkout",
                "[{\"action\":\"click\",\"selector\":\"text=Checkout\"}]", "id", "tess");
    }

    private TestIdentityService identityService(Target t, TestIdentityRepository idRepo) {
        var targets = mock(TargetRepository.class);
        when(targets.findById(t.getId())).thenReturn(Optional.of(t));
        AppProperties p = new AppProperties();
        p.getSecurity().setSecretKey(KEY);
        return new TestIdentityService(idRepo, targets, mock(AccessService.class), mock(AuthorizationGateService.class),
                mock(LoginFlowRunner.class), mock(AuditService.class), p);
    }

    private BusinessFlowRunService service(TestIdentityService identityLookup, AuthorizationGateService gate,
                                           SettingsService settings, BusinessFlowRecipeService recipes,
                                           BusinessFlowRunRepository runs, IdorProbeService idorProbes,
                                           LogicTestService logicTests) {
        return new BusinessFlowRunService(runs, recipes, identityLookup, gate, settings, new FlowStepValidator(),
                idorProbes, logicTests, mock(AccessService.class), mock(AuditService.class));
    }

    private static AuthorizationGateService.GateResult deny(String reason) {
        return new AuthorizationGateService.GateResult(false, reason, null, null, List.of());
    }

    private static AuthorizationGateService.GateResult allowed(Authorization a, Target t) {
        return new AuthorizationGateService.GateResult(true, null, a, t, List.of("93.184.216.34"));
    }

    @Test
    void startIsRefusedWhenTargetDoesNotBelongToTheEngagement() {
        Target t = new Target("t1", "otherEngagement", TargetKind.DOMAIN, "app.example.com", "tess");
        var idRepo = mock(TestIdentityRepository.class);
        when(idRepo.findById("i1")).thenReturn(Optional.of(identity("t1")));
        var identityLookup = identityService(t, idRepo);
        var recipes = mock(BusinessFlowRecipeService.class);
        var runs = mock(BusinessFlowRunRepository.class);
        var svc = service(identityLookup, mock(AuthorizationGateService.class), mock(SettingsService.class),
                recipes, runs, mock(IdorProbeService.class), mock(LogicTestService.class));

        assertThrows(NotFoundException.class, () -> svc.start("e1", "t1", "r1", "i1", "tess@x.com"));
        verifyNoInteractions(runs);
    }

    @Test
    void startIsRefusedWhenActiveScanningIsSwitchedOff() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        Authorization auth = mock(Authorization.class);
        when(auth.isAllowAuthenticated()).thenReturn(true);
        when(auth.isAllowActive()).thenReturn(true);
        var gate = mock(AuthorizationGateService.class);
        when(gate.evaluate(eq("e1"), eq("t1"), eq(ScanCategory.WEB), any(Instant.class))).thenReturn(allowed(auth, t));
        var settings = mock(SettingsService.class);
        when(settings.isActiveScanningEnabled()).thenReturn(false);

        var idRepo = mock(TestIdentityRepository.class);
        when(idRepo.findById("i1")).thenReturn(Optional.of(identity("t1")));
        var identityLookup = identityService(t, idRepo);
        var recipes = mock(BusinessFlowRecipeService.class);
        when(recipes.recipe("t1", "r1")).thenReturn(recipe("t1"));
        var runs = mock(BusinessFlowRunRepository.class);
        var svc = service(identityLookup, gate, settings, recipes, runs, mock(IdorProbeService.class), mock(LogicTestService.class));

        assertThrows(AccessDeniedException.class, () -> svc.start("e1", "t1", "r1", "i1", "tess@x.com"));
        verifyNoInteractions(runs);
    }

    @Test
    void startIsRefusedWhenTheAuthorizationDoesNotAllowActiveTesting() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        Authorization auth = mock(Authorization.class);
        when(auth.isAllowAuthenticated()).thenReturn(true);
        when(auth.isAllowActive()).thenReturn(false);
        var gate = mock(AuthorizationGateService.class);
        when(gate.evaluate(eq("e1"), eq("t1"), eq(ScanCategory.WEB), any(Instant.class))).thenReturn(allowed(auth, t));
        var settings = mock(SettingsService.class);
        when(settings.isActiveScanningEnabled()).thenReturn(true);

        var idRepo = mock(TestIdentityRepository.class);
        when(idRepo.findById("i1")).thenReturn(Optional.of(identity("t1")));
        var identityLookup = identityService(t, idRepo);
        var recipes = mock(BusinessFlowRecipeService.class);
        when(recipes.recipe("t1", "r1")).thenReturn(recipe("t1"));
        var svc = service(identityLookup, gate, settings, recipes, mock(BusinessFlowRunRepository.class),
                mock(IdorProbeService.class), mock(LogicTestService.class));

        assertThrows(AccessDeniedException.class, () -> svc.start("e1", "t1", "r1", "i1", "tess@x.com"));
    }

    @Test
    void startIsRefusedWhenTheGateItselfDenies() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        var gate = mock(AuthorizationGateService.class);
        when(gate.evaluate(eq("e1"), eq("t1"), eq(ScanCategory.WEB), any(Instant.class)))
                .thenReturn(deny("No signed authorization covers this target."));
        var idRepo = mock(TestIdentityRepository.class);
        when(idRepo.findById("i1")).thenReturn(Optional.of(identity("t1")));
        var identityLookup = identityService(t, idRepo);
        var recipes = mock(BusinessFlowRecipeService.class);
        when(recipes.recipe("t1", "r1")).thenReturn(recipe("t1"));
        var svc = service(identityLookup, gate, mock(SettingsService.class), recipes, mock(BusinessFlowRunRepository.class),
                mock(IdorProbeService.class), mock(LogicTestService.class));

        assertThrows(AccessDeniedException.class, () -> svc.start("e1", "t1", "r1", "i1", "tess@x.com"));
    }

    @Test
    void startIsRefusedBeyondFiveRunsInTheLast24Hours() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        Authorization auth = mock(Authorization.class);
        when(auth.isAllowAuthenticated()).thenReturn(true);
        when(auth.isAllowActive()).thenReturn(true);
        var gate = mock(AuthorizationGateService.class);
        when(gate.evaluate(eq("e1"), eq("t1"), eq(ScanCategory.WEB), any(Instant.class))).thenReturn(allowed(auth, t));
        var settings = mock(SettingsService.class);
        when(settings.isActiveScanningEnabled()).thenReturn(true);

        var idRepo = mock(TestIdentityRepository.class);
        when(idRepo.findById("i1")).thenReturn(Optional.of(identity("t1")));
        var identityLookup = identityService(t, idRepo);
        var recipes = mock(BusinessFlowRecipeService.class);
        when(recipes.recipe("t1", "r1")).thenReturn(recipe("t1"));
        var runs = mock(BusinessFlowRunRepository.class);
        when(runs.countByRecipeIdAndCreatedAtAfter(eq("r1"), any(Instant.class))).thenReturn(5L);
        var svc = service(identityLookup, gate, settings, recipes, runs, mock(IdorProbeService.class), mock(LogicTestService.class));

        assertThrows(IllegalArgumentException.class, () -> svc.start("e1", "t1", "r1", "i1", "tess@x.com"));
        verify(runs, never()).save(any());
    }

    @Test
    void startSucceedsAndQueuesTheRunWhenEverythingChecksOut() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        Authorization auth = mock(Authorization.class);
        when(auth.isAllowAuthenticated()).thenReturn(true);
        when(auth.isAllowActive()).thenReturn(true);
        var gate = mock(AuthorizationGateService.class);
        when(gate.evaluate(eq("e1"), eq("t1"), eq(ScanCategory.WEB), any(Instant.class))).thenReturn(allowed(auth, t));
        var settings = mock(SettingsService.class);
        when(settings.isActiveScanningEnabled()).thenReturn(true);

        var idRepo = mock(TestIdentityRepository.class);
        when(idRepo.findById("i1")).thenReturn(Optional.of(identity("t1")));
        var identityLookup = identityService(t, idRepo);
        var recipes = mock(BusinessFlowRecipeService.class);
        when(recipes.recipe("t1", "r1")).thenReturn(recipe("t1"));
        var runs = mock(BusinessFlowRunRepository.class);
        when(runs.countByRecipeIdAndCreatedAtAfter(anyString(), any(Instant.class))).thenReturn(0L);
        when(runs.save(any())).thenAnswer(inv -> inv.getArgument(0));
        var svc = service(identityLookup, gate, settings, recipes, runs, mock(IdorProbeService.class), mock(LogicTestService.class));

        var view = svc.start("e1", "t1", "r1", "i1", "tess@x.com");
        assertEquals(ReconStatus.QUEUED, view.status());
        assertEquals(1, view.totalSteps());
        assertEquals("i1", view.identityId());
        verify(runs).save(any());
    }

    @Test
    void crossCheckIdorNeedsTwoSuccessfulRunsFromDifferentIdentities() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        var idRepo = mock(TestIdentityRepository.class);
        var identityLookup = identityService(t, idRepo);
        var recipes = mock(BusinessFlowRecipeService.class);
        when(recipes.recipe("t1", "r1")).thenReturn(recipe("t1"));
        var runs = mock(BusinessFlowRunRepository.class);
        when(runs.findByRecipeIdAndStatusOrderByCreatedAtDesc("r1", ReconStatus.SUCCEEDED)).thenReturn(List.of());
        var svc = service(identityLookup, mock(AuthorizationGateService.class), mock(SettingsService.class),
                recipes, runs, mock(IdorProbeService.class), mock(LogicTestService.class));

        assertThrows(IllegalArgumentException.class, () -> svc.crossCheckIdor("e1", "t1", "r1", "tess@x.com"));
    }

    @Test
    void crossCheckIdorBuildsAndRunsAProbeFromTwoSuccessfulRuns() {
        Target t = new Target("t1", "e1", TargetKind.DOMAIN, "app.example.com", "tess");
        var idRepo = mock(TestIdentityRepository.class);
        var identityLookup = identityService(t, idRepo);
        var recipes = mock(BusinessFlowRecipeService.class);
        when(recipes.recipe("t1", "r1")).thenReturn(recipe("t1"));

        BusinessFlowRun runA = new BusinessFlowRun("ra", "e1", "t1", "r1", "idA", 3, "tess");
        runA.setStatus(ReconStatus.SUCCEEDED);
        runA.setExtractedOrderId("101");
        runA.setOrderDetailUrl("https://app.example.com/api/orders/101");
        BusinessFlowRun runB = new BusinessFlowRun("rb", "e1", "t1", "r1", "idB", 3, "tess");
        runB.setStatus(ReconStatus.SUCCEEDED);
        runB.setExtractedOrderId("102");
        runB.setOrderDetailUrl("https://app.example.com/api/orders/102");

        var runs = mock(BusinessFlowRunRepository.class);
        when(runs.findByRecipeIdAndStatusOrderByCreatedAtDesc("r1", ReconStatus.SUCCEEDED))
                .thenReturn(List.of(runA, runB));

        var idorProbes = mock(IdorProbeService.class);
        var probeView = new IdorProbeService.View("p1", "t1", "Guided-flow-Checkout",
                "https://app.example.com/api/orders/{id}", "GET", null, "idA", "101", "idB", "102", "tess", Instant.now());
        when(idorProbes.create(eq("e1"), eq("t1"), anyString(), eq("https://app.example.com/api/orders/{id}"),
                eq("GET"), eq(null), eq("idA"), eq("101"), eq("idB"), eq("102"), anyString())).thenReturn(probeView);

        var logicTests = mock(LogicTestService.class);
        var runResult = new LogicTestService.RunResult("sr1", List.of(), 1);
        when(logicTests.runIdorCheck("e1", "t1", "p1", "tess@x.com")).thenReturn(runResult);

        var svc = service(identityLookup, mock(AuthorizationGateService.class), mock(SettingsService.class),
                recipes, runs, idorProbes, logicTests);

        var result = svc.crossCheckIdor("e1", "t1", "r1", "tess@x.com");
        assertEquals("p1", result.probeId());
        assertEquals(1, result.runResult().vulnerableCount());
        verify(idorProbes).create(eq("e1"), eq("t1"), anyString(), eq("https://app.example.com/api/orders/{id}"),
                eq("GET"), eq(null), eq("idA"), eq("101"), eq("idB"), eq("102"), anyString());
    }

    // ---- "watch it live" frame serving (see LiveFrameReader) ----

    @Test
    void liveFrameReadsTheCurrentJpegWhileTheRunIsRunning(@TempDir Path dir) throws Exception {
        Files.write(dir.resolve("live.jpg"), new byte[] { 1, 2, 3 });
        BusinessFlowRun run = new BusinessFlowRun("run1", "e1", "t1", "r1", "i1", 3, "tess");
        run.setStatus(ReconStatus.RUNNING);
        run.setWorkDir(dir.toString());
        var runs = mock(BusinessFlowRunRepository.class);
        when(runs.findById("run1")).thenReturn(Optional.of(run));
        var svc = service(mock(TestIdentityService.class), mock(AuthorizationGateService.class), mock(SettingsService.class),
                mock(BusinessFlowRecipeService.class), runs, mock(IdorProbeService.class), mock(LogicTestService.class));

        assertArrayEquals(new byte[] { 1, 2, 3 }, svc.liveFrame("run1"));
    }

    @Test
    void liveFrameIsNullOnceTheRunHasLeftRunningEvenIfTheOldFrameIsStillOnDisk(@TempDir Path dir) throws Exception {
        Files.write(dir.resolve("live.jpg"), new byte[] { 1, 2, 3 });
        BusinessFlowRun run = new BusinessFlowRun("run1", "e1", "t1", "r1", "i1", 3, "tess");
        run.setStatus(ReconStatus.SUCCEEDED);
        run.setWorkDir(dir.toString());
        var runs = mock(BusinessFlowRunRepository.class);
        when(runs.findById("run1")).thenReturn(Optional.of(run));
        var svc = service(mock(TestIdentityService.class), mock(AuthorizationGateService.class), mock(SettingsService.class),
                mock(BusinessFlowRecipeService.class), runs, mock(IdorProbeService.class), mock(LogicTestService.class));

        assertNull(svc.liveFrame("run1"));
    }

    @Test
    void liveFrameIsNullWhenRunningButNoFrameHasLandedYet(@TempDir Path dir) {
        BusinessFlowRun run = new BusinessFlowRun("run1", "e1", "t1", "r1", "i1", 3, "tess");
        run.setStatus(ReconStatus.RUNNING);
        run.setWorkDir(dir.toString());
        var runs = mock(BusinessFlowRunRepository.class);
        when(runs.findById("run1")).thenReturn(Optional.of(run));
        var svc = service(mock(TestIdentityService.class), mock(AuthorizationGateService.class), mock(SettingsService.class),
                mock(BusinessFlowRecipeService.class), runs, mock(IdorProbeService.class), mock(LogicTestService.class));

        assertNull(svc.liveFrame("run1"));
    }
}
