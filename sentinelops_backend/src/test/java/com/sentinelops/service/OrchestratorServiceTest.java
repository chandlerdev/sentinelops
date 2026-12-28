package com.sentinelops.service;

import com.sentinelops.entity.IdorStatus;
import com.sentinelops.entity.ScanMode;
import com.sentinelops.entity.Target;
import com.sentinelops.entity.TargetKind;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** "Run all": when no identity is given, a zero-credential crack is tried first (see LogicTestServiceTest
 *  for the crack mechanics themselves) - this only checks how OrchestratorService reacts to its outcome. */
class OrchestratorServiceTest {

    private static Target target(TargetKind kind) {
        return new Target("t1", "e1", kind, "app.example.com", "tess");
    }

    private OrchestratorService service(TestIdentityService identityLookup, ScanService scans, LogicTestService logic) {
        EndpointInventoryService inventory = mock(EndpointInventoryService.class);
        when(inventory.list(any(), any())).thenReturn(List.of());
        when(logic.runDnsHygieneCheck(any(), any(), any())).thenReturn(new LogicTestService.RunResult("dns-run", List.of(), 0));
        when(logic.runMethodDiscoveryCheck(any(), any(), any(), any(), any()))
                .thenReturn(new LogicTestService.RunResult("meth-run", List.of(), 0));
        return new OrchestratorService(identityLookup, scans, logic, inventory,
                mock(AuthBypassProbeService.class), mock(IdorProbeService.class));
    }

    @Test
    void noIdentityAndSuccessfulCrackCascadesIntoIdentityBasedSteps() {
        TestIdentityService identityLookup = mock(TestIdentityService.class);
        ScanService scans = mock(ScanService.class);
        LogicTestService logic = mock(LogicTestService.class);
        when(identityLookup.target("e1", "t1")).thenReturn(target(TargetKind.DOMAIN));
        when(scans.requestScan(any(), any(), any(), any(), any()))
                .thenReturn(new ScanService.ScanRequested("r1", List.of("r1"), ScanMode.ACTIVE));
        when(logic.runCredentialCrack("e1", "t1", "tess"))
                .thenReturn(new LogicTestService.CrackCheckResult(true, false, "auto-id-1", 5, "cracked it"));
        when(identityLookup.testLogin("e1", "t1", "auto-id-1", "tess"))
                .thenReturn(new TestIdentityService.LoginTestResult(true, 200, true, false, "ok"));
        when(logic.runAuthChecks("e1", "t1", "auto-id-1", "tess"))
                .thenReturn(new LogicTestService.RunResult("run1", List.of(), 0));
        when(logic.runDefaultCredentialCheck("e1", "t1", "auto-id-1", "tess"))
                .thenReturn(new LogicTestService.RunResult("run2", List.of(), 0));

        var summary = service(identityLookup, scans, logic).runAll("e1", "t1", null, "tess");

        assertFalse(summary.needsCredentials());
        assertEquals("auto-id-1", summary.autoCreatedIdentityId());
        assertTrue(summary.steps().stream().anyMatch(s -> s.step().equals("Zero-credential login crack") && s.ok()));
        verify(logic).runAuthChecks("e1", "t1", "auto-id-1", "tess");
        verify(logic).runDefaultCredentialCheck("e1", "t1", "auto-id-1", "tess");
    }

    @Test
    void noIdentityAndFailedCrackAsksForCredentialsWithoutCascading() {
        TestIdentityService identityLookup = mock(TestIdentityService.class);
        ScanService scans = mock(ScanService.class);
        LogicTestService logic = mock(LogicTestService.class);
        when(identityLookup.target("e1", "t1")).thenReturn(target(TargetKind.DOMAIN));
        when(scans.requestScan(any(), any(), any(), any(), any()))
                .thenReturn(new ScanService.ScanRequested("r1", List.of("r1"), ScanMode.ACTIVE));
        when(logic.runCredentialCrack("e1", "t1", "tess"))
                .thenReturn(new LogicTestService.CrackCheckResult(false, false, null, 200, "nothing worked"));

        var summary = service(identityLookup, scans, logic).runAll("e1", "t1", null, "tess");

        assertTrue(summary.needsCredentials());
        assertNull(summary.autoCreatedIdentityId());
        verify(logic, never()).runAuthChecks(any(), any(), any(), any());
    }

    @Test
    void cidrTargetsSkipCrackingEntirely() {
        TestIdentityService identityLookup = mock(TestIdentityService.class);
        ScanService scans = mock(ScanService.class);
        LogicTestService logic = mock(LogicTestService.class);
        when(identityLookup.target("e1", "t1")).thenReturn(target(TargetKind.CIDR));
        when(scans.requestScan(any(), any(), any(), any(), any()))
                .thenReturn(new ScanService.ScanRequested("r1", List.of("r1"), ScanMode.ACTIVE));

        var summary = service(identityLookup, scans, logic).runAll("e1", "t1", null, "tess");

        assertFalse(summary.needsCredentials());
        verify(logic, never()).runCredentialCrack(any(), any(), any());
    }

    @Test
    void anIdentityGivenNeverTriesToCrack() {
        TestIdentityService identityLookup = mock(TestIdentityService.class);
        ScanService scans = mock(ScanService.class);
        LogicTestService logic = mock(LogicTestService.class);
        when(identityLookup.target("e1", "t1")).thenReturn(target(TargetKind.DOMAIN));
        when(scans.requestScan(any(), any(), any(), any(), any()))
                .thenReturn(new ScanService.ScanRequested("r1", List.of("r1"), ScanMode.ACTIVE));
        when(identityLookup.testLogin("e1", "t1", "given-id", "tess"))
                .thenReturn(new TestIdentityService.LoginTestResult(true, 200, true, false, "ok"));
        when(logic.runAuthChecks("e1", "t1", "given-id", "tess"))
                .thenReturn(new LogicTestService.RunResult("run1", List.of(), 0));
        when(logic.runDefaultCredentialCheck("e1", "t1", "given-id", "tess"))
                .thenReturn(new LogicTestService.RunResult("run2", List.of(), 0));

        var summary = service(identityLookup, scans, logic).runAll("e1", "t1", "given-id", "tess");

        assertFalse(summary.needsCredentials());
        assertNull(summary.autoCreatedIdentityId());
        verify(logic, never()).runCredentialCrack(any(), any(), any());
    }

    // ---------------- auto-discovered checks (safe tier, from the API inventory) ----------------

    private static EndpointInventoryService.View endpointView(String id, String method, String url, String pathParams,
                                                               boolean authIndicator, boolean resourceBased, String ownerIdentityId) {
        return new EndpointInventoryService.View(id, method, url, pathParams, null, null, 200, "application/json",
                null, authIndicator, resourceBased, false, ownerIdentityId, IdorStatus.UNTESTED, null, Instant.now());
    }

    @Test
    void autoRunsNoSessionAuthBypassForADiscoveredAuthenticatedEndpoint() {
        TestIdentityService identityLookup = mock(TestIdentityService.class);
        ScanService scans = mock(ScanService.class);
        LogicTestService logic = mock(LogicTestService.class);
        EndpointInventoryService inventory = mock(EndpointInventoryService.class);
        AuthBypassProbeService authBypassProbes = mock(AuthBypassProbeService.class);
        IdorProbeService idorProbes = mock(IdorProbeService.class);

        when(identityLookup.target("e1", "t1")).thenReturn(target(TargetKind.DOMAIN));
        when(scans.requestScan(any(), any(), any(), any(), any()))
                .thenReturn(new ScanService.ScanRequested("r1", List.of("r1"), ScanMode.ACTIVE));
        when(logic.runCredentialCrack("e1", "t1", "tess"))
                .thenReturn(new LogicTestService.CrackCheckResult(false, false, null, 10, "no luck"));
        when(logic.runDnsHygieneCheck("e1", "t1", "tess")).thenReturn(new LogicTestService.RunResult("dns", List.of(), 0));

        EndpointInventoryService.View ep = endpointView("ep1", "GET", "https://app.example.com/api/account", null,
                true, false, "identity-a");
        when(inventory.list("e1", "t1")).thenReturn(List.of(ep));
        when(authBypassProbes.list("e1", "t1")).thenReturn(List.of());
        when(authBypassProbes.create(eq("e1"), eq("t1"), any(), eq("GET"), eq("https://app.example.com/api/account"),
                isNull(), eq("tess"))).thenReturn(new AuthBypassProbeService.View("probe-1", "t1", "Auto no-session 1",
                "GET", "https://app.example.com/api/account", null, "tess", Instant.now()));
        when(logic.runAuthBypassCheck("e1", "t1", "probe-1", "tess"))
                .thenReturn(new LogicTestService.RunResult("run-ab", List.of(), 1));
        when(logic.runMethodDiscoveryCheck(any(), any(), any(), any(), any()))
                .thenReturn(new LogicTestService.RunResult("run-meth", List.of(), 0));

        var svc = new OrchestratorService(identityLookup, scans, logic, inventory, authBypassProbes, idorProbes);
        var summary = svc.runAll("e1", "t1", null, "tess");

        verify(authBypassProbes).create(eq("e1"), eq("t1"), any(), eq("GET"),
                eq("https://app.example.com/api/account"), isNull(), eq("tess"));
        verify(logic).runAuthBypassCheck("e1", "t1", "probe-1", "tess");
        assertTrue(summary.steps().stream().anyMatch(s -> s.step().startsWith("No-session auth-bypass checks") && s.ok()
                && s.detail().contains("1 confirmed finding")));
    }

    @Test
    void autoPairsIdorFromTwoIdentitiesOwnObservationsOfTheSameUrlShape() {
        TestIdentityService identityLookup = mock(TestIdentityService.class);
        ScanService scans = mock(ScanService.class);
        LogicTestService logic = mock(LogicTestService.class);
        EndpointInventoryService inventory = mock(EndpointInventoryService.class);
        AuthBypassProbeService authBypassProbes = mock(AuthBypassProbeService.class);
        IdorProbeService idorProbes = mock(IdorProbeService.class);

        when(identityLookup.target("e1", "t1")).thenReturn(target(TargetKind.DOMAIN));
        when(scans.requestScan(any(), any(), any(), any(), any()))
                .thenReturn(new ScanService.ScanRequested("r1", List.of("r1"), ScanMode.ACTIVE));
        when(logic.runCredentialCrack("e1", "t1", "tess"))
                .thenReturn(new LogicTestService.CrackCheckResult(false, false, null, 10, "no luck"));
        when(logic.runDnsHygieneCheck("e1", "t1", "tess")).thenReturn(new LogicTestService.RunResult("dns", List.of(), 0));

        EndpointInventoryService.View a = endpointView("ep-a", "GET", "https://app.example.com/api/orders/145", "id=145",
                true, true, "identity-a");
        EndpointInventoryService.View b = endpointView("ep-b", "GET", "https://app.example.com/api/orders/212", "id=212",
                true, true, "identity-b");
        when(inventory.list("e1", "t1")).thenReturn(List.of(a, b));
        when(authBypassProbes.list("e1", "t1")).thenReturn(List.of());
        when(authBypassProbes.create(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(new AuthBypassProbeService.View("ab", "t1", "x", "GET", "u", null, "tess", Instant.now()));
        when(logic.runAuthBypassCheck(any(), any(), any(), any())).thenReturn(new LogicTestService.RunResult("run-ab", List.of(), 0));
        when(idorProbes.list("e1", "t1")).thenReturn(List.of());
        when(idorProbes.create(eq("e1"), eq("t1"), any(), eq("https://app.example.com/api/orders/{id}"), eq("GET"),
                isNull(), eq("identity-a"), eq("145"), eq("identity-b"), eq("212"), eq("tess")))
                .thenReturn(new IdorProbeService.View("idor-1", "t1", "Auto IDOR 1", "https://app.example.com/api/orders/{id}",
                        "GET", null, "identity-a", "145", "identity-b", "212", "tess", Instant.now()));
        when(logic.runIdorCheck("e1", "t1", "idor-1", "tess"))
                .thenReturn(new LogicTestService.RunResult("run-idor", List.of(), 1));
        when(logic.runMethodDiscoveryCheck(any(), any(), any(), any(), any()))
                .thenReturn(new LogicTestService.RunResult("run-meth", List.of(), 0));

        var svc = new OrchestratorService(identityLookup, scans, logic, inventory, authBypassProbes, idorProbes);
        var summary = svc.runAll("e1", "t1", null, "tess");

        verify(idorProbes).create(eq("e1"), eq("t1"), any(), eq("https://app.example.com/api/orders/{id}"), eq("GET"),
                isNull(), eq("identity-a"), eq("145"), eq("identity-b"), eq("212"), eq("tess"));
        verify(logic).runIdorCheck("e1", "t1", "idor-1", "tess");
        assertTrue(summary.steps().stream().anyMatch(s -> s.step().startsWith("IDOR cross-account checks") && s.ok()
                && s.detail().contains("1 confirmed finding")));
    }

    @Test
    void idorAutoPairIsSkippedWhenOnlyOneIdentityHasEverTouchedTheShape() {
        TestIdentityService identityLookup = mock(TestIdentityService.class);
        ScanService scans = mock(ScanService.class);
        LogicTestService logic = mock(LogicTestService.class);
        EndpointInventoryService inventory = mock(EndpointInventoryService.class);
        AuthBypassProbeService authBypassProbes = mock(AuthBypassProbeService.class);
        IdorProbeService idorProbes = mock(IdorProbeService.class);

        when(identityLookup.target("e1", "t1")).thenReturn(target(TargetKind.DOMAIN));
        when(scans.requestScan(any(), any(), any(), any(), any()))
                .thenReturn(new ScanService.ScanRequested("r1", List.of("r1"), ScanMode.ACTIVE));
        when(logic.runCredentialCrack("e1", "t1", "tess"))
                .thenReturn(new LogicTestService.CrackCheckResult(false, false, null, 10, "no luck"));
        when(logic.runDnsHygieneCheck("e1", "t1", "tess")).thenReturn(new LogicTestService.RunResult("dns", List.of(), 0));

        EndpointInventoryService.View onlyOne = endpointView("ep-a", "GET", "https://app.example.com/api/orders/145",
                "id=145", false, true, "identity-a");
        when(inventory.list("e1", "t1")).thenReturn(List.of(onlyOne));
        when(logic.runMethodDiscoveryCheck(any(), any(), any(), any(), any()))
                .thenReturn(new LogicTestService.RunResult("run-meth", List.of(), 0));

        var svc = new OrchestratorService(identityLookup, scans, logic, inventory, authBypassProbes, idorProbes);
        var summary = svc.runAll("e1", "t1", null, "tess");

        verify(idorProbes, never()).create(any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any());
        assertTrue(summary.steps().stream().anyMatch(s -> s.step().startsWith("IDOR cross-account checks") && !s.ok()
                && s.detail().contains("only one test identity")));
    }

    @Test
    void autoMethodDiscoverySendsOneOptionsProbePerDistinctUrlAndFlagsExtraMethods() {
        TestIdentityService identityLookup = mock(TestIdentityService.class);
        ScanService scans = mock(ScanService.class);
        LogicTestService logic = mock(LogicTestService.class);
        EndpointInventoryService inventory = mock(EndpointInventoryService.class);
        AuthBypassProbeService authBypassProbes = mock(AuthBypassProbeService.class);
        IdorProbeService idorProbes = mock(IdorProbeService.class);

        when(identityLookup.target("e1", "t1")).thenReturn(target(TargetKind.DOMAIN));
        when(scans.requestScan(any(), any(), any(), any(), any()))
                .thenReturn(new ScanService.ScanRequested("r1", List.of("r1"), ScanMode.ACTIVE));
        when(logic.runCredentialCrack("e1", "t1", "tess"))
                .thenReturn(new LogicTestService.CrackCheckResult(false, false, null, 10, "no luck"));
        when(logic.runDnsHygieneCheck("e1", "t1", "tess")).thenReturn(new LogicTestService.RunResult("dns", List.of(), 0));

        // Two distinct URLs - a GET endpoint also observed as GET, and a second row for the SAME url+method
        // (should not cause a second OPTIONS probe, since it's deduped by URL).
        EndpointInventoryService.View ep1 = endpointView("ep1", "GET", "https://app.example.com/api/items/23", "id=23",
                false, true, "identity-a");
        EndpointInventoryService.View ep2 = endpointView("ep2", "GET", "https://app.example.com/api/account", null,
                true, false, "identity-a");
        when(inventory.list("e1", "t1")).thenReturn(List.of(ep1, ep2));
        when(authBypassProbes.list("e1", "t1")).thenReturn(List.of());
        when(authBypassProbes.create(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(new AuthBypassProbeService.View("ab", "t1", "x", "GET", "u", null, "tess", Instant.now()));
        when(logic.runAuthBypassCheck(any(), any(), any(), any())).thenReturn(new LogicTestService.RunResult("run-ab", List.of(), 0));

        var flaggedCheck = new LogicTestService.CheckView("METH-01", "Endpoint declares support for additional HTTP methods",
                "NEEDS_MANUAL_REVIEW", null, "declares PUT");
        var cleanCheck = new LogicTestService.CheckView("METH-01", "Endpoint declares support for additional HTTP methods",
                "NOT_VULNERABLE", null, "no extra methods");
        when(logic.runMethodDiscoveryCheck(eq("e1"), eq("t1"), eq("https://app.example.com/api/items/23"), eq("GET"), eq("tess")))
                .thenReturn(new LogicTestService.RunResult("run-meth-1", List.of(flaggedCheck), 0));
        when(logic.runMethodDiscoveryCheck(eq("e1"), eq("t1"), eq("https://app.example.com/api/account"), eq("GET"), eq("tess")))
                .thenReturn(new LogicTestService.RunResult("run-meth-2", List.of(cleanCheck), 0));

        var svc = new OrchestratorService(identityLookup, scans, logic, inventory, authBypassProbes, idorProbes);
        var summary = svc.runAll("e1", "t1", null, "tess");

        verify(logic).runMethodDiscoveryCheck("e1", "t1", "https://app.example.com/api/items/23", "GET", "tess");
        verify(logic).runMethodDiscoveryCheck("e1", "t1", "https://app.example.com/api/account", "GET", "tess");
        verify(logic, times(2)).runMethodDiscoveryCheck(any(), any(), any(), any(), any());
        assertTrue(summary.steps().stream().anyMatch(s -> s.step().startsWith("HTTP method discovery") && s.ok()
                && s.detail().contains("1 of 2 URL(s) declared a state-changing method")));
    }
}
