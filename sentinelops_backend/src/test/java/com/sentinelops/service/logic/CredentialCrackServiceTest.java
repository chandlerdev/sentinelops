package com.sentinelops.service.logic;

import com.sentinelops.entity.Target;
import com.sentinelops.entity.TargetKind;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class CredentialCrackServiceTest {

    private static Target target(TargetKind kind) {
        return new Target("t1", "e1", kind, "app.example.com", "tess");
    }

    private static LoginFlowRunner.LoginOutcome outcome(int status, String detail) {
        return new LoginFlowRunner.LoginOutcome(status >= 200 && status < 300, status, false, null, detail);
    }

    @Test
    void cidrTargetsAreNotApplicable() {
        var svc = new CredentialCrackService(mock(LoginFlowRunner.class), mock(LoginEndpointDiscovery.class),
                mock(UsernameHarvester.class));

        var result = svc.attempt(target(TargetKind.CIDR));

        assertFalse(result.endpointFound());
        assertFalse(result.cracked());
    }

    @Test
    void noEndpointFoundMeansNotCracked() {
        var discovery = mock(LoginEndpointDiscovery.class);
        when(discovery.discover(any())).thenReturn(
                new LoginEndpointDiscovery.Discovery(false, false, null, null, null, "nothing found"));
        var svc = new CredentialCrackService(mock(LoginFlowRunner.class), discovery, mock(UsernameHarvester.class));

        var result = svc.attempt(target(TargetKind.DOMAIN));

        assertFalse(result.endpointFound());
        assertFalse(result.cracked());
    }

    @Test
    void bogusCredentialsAcceptedShortCircuitsAsCracked() {
        var discovery = mock(LoginEndpointDiscovery.class);
        when(discovery.discover(any())).thenReturn(new LoginEndpointDiscovery.Discovery(
                true, true, "https://app.example.com/api/login", "email", "password", "accepted bogus creds"));
        var svc = new CredentialCrackService(mock(LoginFlowRunner.class), discovery, mock(UsernameHarvester.class));

        var result = svc.attempt(target(TargetKind.DOMAIN));

        assertTrue(result.cracked());
        assertTrue(result.bogusCredsAccepted());
        assertNotNull(result.crackedPasswordForPersistOnly());
    }

    @Test
    void aSuccessfulGuessStopsImmediatelyAndNeverLeaksThePasswordInDetail() {
        var discovery = mock(LoginEndpointDiscovery.class);
        when(discovery.discover(any())).thenReturn(new LoginEndpointDiscovery.Discovery(
                true, false, "https://app.example.com/api/login", "email", "password", "plausible endpoint"));
        var harvester = mock(UsernameHarvester.class);
        when(harvester.candidateUsernames("t1")).thenReturn(List.of("admin"));
        LoginFlowRunner runner = mock(LoginFlowRunner.class);
        // first weak password in the list fails, second succeeds
        when(runner.attempt(any(), eq(AuthSessionChecks.COMMON_WEAK_PASSWORDS.get(0))))
                .thenReturn(outcome(401, "invalid credentials"));
        when(runner.attempt(any(), eq(AuthSessionChecks.COMMON_WEAK_PASSWORDS.get(1))))
                .thenReturn(outcome(200, "ok"));

        var svc = new CredentialCrackService(runner, discovery, harvester);
        var result = svc.attempt(target(TargetKind.DOMAIN));

        assertTrue(result.cracked());
        assertFalse(result.bogusCredsAccepted());
        assertEquals("admin", result.crackedUsername());
        assertEquals(AuthSessionChecks.COMMON_WEAK_PASSWORDS.get(1), result.crackedPasswordForPersistOnly());
        assertEquals(2, result.attemptsMade());
        assertFalse(result.detail().contains(AuthSessionChecks.COMMON_WEAK_PASSWORDS.get(1)));
    }

    @Test
    void aLockoutSignalStopsTheCrackEarly() {
        var discovery = mock(LoginEndpointDiscovery.class);
        when(discovery.discover(any())).thenReturn(new LoginEndpointDiscovery.Discovery(
                true, false, "https://app.example.com/api/login", "email", "password", "plausible endpoint"));
        var harvester = mock(UsernameHarvester.class);
        when(harvester.candidateUsernames("t1")).thenReturn(List.of("admin", "root"));
        LoginFlowRunner runner = mock(LoginFlowRunner.class);
        when(runner.attempt(any(), anyString())).thenReturn(outcome(429, "too many attempts"));

        var svc = new CredentialCrackService(runner, discovery, harvester);
        var result = svc.attempt(target(TargetKind.DOMAIN));

        assertFalse(result.cracked());
        assertEquals(1, result.attemptsMade());
        verify(runner, times(1)).attempt(any(), anyString());
    }

    @Test
    void exhaustingAllCandidatesWithNoSuccessIsNotCracked() {
        var discovery = mock(LoginEndpointDiscovery.class);
        when(discovery.discover(any())).thenReturn(new LoginEndpointDiscovery.Discovery(
                true, false, "https://app.example.com/api/login", "email", "password", "plausible endpoint"));
        var harvester = mock(UsernameHarvester.class);
        when(harvester.candidateUsernames("t1")).thenReturn(List.of("admin"));
        LoginFlowRunner runner = mock(LoginFlowRunner.class);
        when(runner.attempt(any(), anyString())).thenReturn(outcome(401, "invalid credentials"));

        var svc = new CredentialCrackService(runner, discovery, harvester);
        var result = svc.attempt(target(TargetKind.DOMAIN));

        assertFalse(result.cracked());
        assertEquals(AuthSessionChecks.COMMON_WEAK_PASSWORDS.size(), result.attemptsMade());
    }
}
