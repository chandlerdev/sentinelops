package com.sentinelops.service;

import com.sentinelops.entity.ScanMode;
import com.sentinelops.entity.Target;
import com.sentinelops.entity.TargetKind;
import org.junit.jupiter.api.Test;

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
        return new OrchestratorService(identityLookup, scans, logic);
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
                .thenReturn(new TestIdentityService.LoginTestResult(true, 200, true, "ok"));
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
                .thenReturn(new TestIdentityService.LoginTestResult(true, 200, true, "ok"));
        when(logic.runAuthChecks("e1", "t1", "given-id", "tess"))
                .thenReturn(new LogicTestService.RunResult("run1", List.of(), 0));
        when(logic.runDefaultCredentialCheck("e1", "t1", "given-id", "tess"))
                .thenReturn(new LogicTestService.RunResult("run2", List.of(), 0));

        var summary = service(identityLookup, scans, logic).runAll("e1", "t1", "given-id", "tess");

        assertFalse(summary.needsCredentials());
        assertNull(summary.autoCreatedIdentityId());
        verify(logic, never()).runCredentialCrack(any(), any(), any());
    }
}
