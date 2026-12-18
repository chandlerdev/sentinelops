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

    private static UserInfoCredentialHarvester noHarvest() {
        var harvester = mock(UserInfoCredentialHarvester.class);
        when(harvester.harvest(anyString())).thenReturn(UserInfoCredentialHarvester.Harvest.none());
        return harvester;
    }

    @Test
    void cidrTargetsAreNotApplicable() {
        var svc = new CredentialCrackService(mock(LoginFlowRunner.class), mock(LoginEndpointDiscovery.class),
                mock(UsernameHarvester.class), noHarvest());

        var result = svc.attempt(target(TargetKind.CIDR));

        assertFalse(result.endpointFound());
        assertFalse(result.cracked());
    }

    @Test
    void noEndpointFoundMeansNotCracked() {
        var discovery = mock(LoginEndpointDiscovery.class);
        when(discovery.discover(any())).thenReturn(
                new LoginEndpointDiscovery.Discovery(false, false, null, null, null, "nothing found"));
        var svc = new CredentialCrackService(mock(LoginFlowRunner.class), discovery, mock(UsernameHarvester.class),
                noHarvest());

        var result = svc.attempt(target(TargetKind.DOMAIN));

        assertFalse(result.endpointFound());
        assertFalse(result.cracked());
    }

    @Test
    void bogusCredentialsAcceptedShortCircuitsAsCracked() {
        var discovery = mock(LoginEndpointDiscovery.class);
        when(discovery.discover(any())).thenReturn(new LoginEndpointDiscovery.Discovery(
                true, true, "https://app.example.com/api/login", "email", "password", "accepted bogus creds"));
        var svc = new CredentialCrackService(mock(LoginFlowRunner.class), discovery, mock(UsernameHarvester.class),
                noHarvest());

        var result = svc.attempt(target(TargetKind.DOMAIN));

        assertTrue(result.cracked());
        assertTrue(result.bogusCredsAccepted());
        assertFalse(result.credentialsLeakedViaResponse());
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

        var svc = new CredentialCrackService(runner, discovery, harvester, noHarvest());
        var result = svc.attempt(target(TargetKind.DOMAIN));

        assertTrue(result.cracked());
        assertFalse(result.bogusCredsAccepted());
        assertFalse(result.credentialsLeakedViaResponse());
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

        var svc = new CredentialCrackService(runner, discovery, harvester, noHarvest());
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

        var svc = new CredentialCrackService(runner, discovery, harvester, noHarvest());
        var result = svc.attempt(target(TargetKind.DOMAIN));

        assertFalse(result.cracked());
        assertEquals(AuthSessionChecks.COMMON_WEAK_PASSWORDS.size(), result.attemptsMade());
    }

    @Test
    void aHarvestedEmailIsTriedBeforeTheGenericCommonUsernameList() {
        var discovery = mock(LoginEndpointDiscovery.class);
        when(discovery.discover(any())).thenReturn(new LoginEndpointDiscovery.Discovery(
                true, false, "https://app.example.com/api/login", "email", "password", "plausible endpoint"));
        var harvester = mock(UsernameHarvester.class);
        when(harvester.candidateUsernames("t1")).thenReturn(List.of("admin"));
        var userInfoHarvester = mock(UserInfoCredentialHarvester.class);
        when(userInfoHarvester.harvest("t1")).thenReturn(
                new UserInfoCredentialHarvester.Harvest(List.of("real.user@example.com"), null, null));
        LoginFlowRunner runner = mock(LoginFlowRunner.class);
        when(runner.attempt(any(), anyString())).thenReturn(outcome(401, "invalid credentials"));

        var svc = new CredentialCrackService(runner, discovery, harvester, userInfoHarvester);
        var result = svc.attempt(target(TargetKind.DOMAIN));

        assertFalse(result.cracked());
        // harvested email's weak-password sweep + the generic "admin" sweep, both exhausted
        assertEquals(AuthSessionChecks.COMMON_WEAK_PASSWORDS.size() * 2, result.attemptsMade());
    }

    @Test
    void aHarvestedDirectPairThatLogsInShortCircuitsAsLeakedAndNeverReachesTheCommonPasswordLoop() {
        var discovery = mock(LoginEndpointDiscovery.class);
        when(discovery.discover(any())).thenReturn(new LoginEndpointDiscovery.Discovery(
                true, false, "https://app.example.com/api/login", "email", "password", "plausible endpoint"));
        var harvester = mock(UsernameHarvester.class);
        when(harvester.candidateUsernames("t1")).thenReturn(List.of("admin"));
        var userInfoHarvester = mock(UserInfoCredentialHarvester.class);
        when(userInfoHarvester.harvest("t1")).thenReturn(
                new UserInfoCredentialHarvester.Harvest(List.of("leaked@example.com"), "leaked@example.com", "Hunter2!"));
        LoginFlowRunner runner = mock(LoginFlowRunner.class);
        when(runner.attempt(any(), eq("Hunter2!"))).thenReturn(outcome(200, "ok"));

        var svc = new CredentialCrackService(runner, discovery, harvester, userInfoHarvester);
        var result = svc.attempt(target(TargetKind.DOMAIN));

        assertTrue(result.cracked());
        assertTrue(result.credentialsLeakedViaResponse());
        assertFalse(result.bogusCredsAccepted());
        assertEquals("leaked@example.com", result.crackedUsername());
        assertEquals("Hunter2!", result.crackedPasswordForPersistOnly());
        assertEquals(1, result.attemptsMade());
        assertFalse(result.detail().contains("Hunter2!"));
        verify(runner, times(1)).attempt(any(), anyString());
    }

    @Test
    void aHarvestedDirectPairThatFailsFallsThroughToTheNormalFlow() {
        var discovery = mock(LoginEndpointDiscovery.class);
        when(discovery.discover(any())).thenReturn(new LoginEndpointDiscovery.Discovery(
                true, false, "https://app.example.com/api/login", "email", "password", "plausible endpoint"));
        var harvester = mock(UsernameHarvester.class);
        when(harvester.candidateUsernames("t1")).thenReturn(List.of("admin"));
        var userInfoHarvester = mock(UserInfoCredentialHarvester.class);
        when(userInfoHarvester.harvest("t1")).thenReturn(
                new UserInfoCredentialHarvester.Harvest(List.of("leaked@example.com"), "leaked@example.com", "stale-pw"));
        LoginFlowRunner runner = mock(LoginFlowRunner.class);
        when(runner.attempt(any(), eq("stale-pw"))).thenReturn(outcome(401, "invalid credentials"));
        when(runner.attempt(any(), anyString())).thenReturn(outcome(401, "invalid credentials"));

        var svc = new CredentialCrackService(runner, discovery, harvester, userInfoHarvester);
        var result = svc.attempt(target(TargetKind.DOMAIN));

        assertFalse(result.cracked());
        assertFalse(result.credentialsLeakedViaResponse());
        // The direct pair check itself is outside the capped attempt budget; the normal loop then still
        // tries both usernames (leaked@example.com, admin) x the weak-password list.
        assertEquals(AuthSessionChecks.COMMON_WEAK_PASSWORDS.size() * 2, result.attemptsMade());
    }
}
