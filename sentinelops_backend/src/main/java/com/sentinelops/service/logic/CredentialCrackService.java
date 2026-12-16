package com.sentinelops.service.logic;

import com.sentinelops.entity.SessionType;
import com.sentinelops.entity.Target;
import com.sentinelops.entity.TargetKind;
import com.sentinelops.entity.TestIdentity;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.UUID;

/**
 * Attempts to crack a target's login with ZERO prior credentials: discover a plausible login endpoint
 * ({@link LoginEndpointDiscovery}), then try a bounded list of common usernames ({@link UsernameHarvester})
 * x common weak passwords ({@link AuthSessionChecks#COMMON_WEAK_PASSWORDS}) against it. Stops immediately
 * on the first success or the first lockout/rate-limit signal, and never exceeds {@link #MAX_ATTEMPTS}
 * login attempts regardless. The cracked password is only ever handed back in-memory to the caller so it
 * can be persisted (encrypted) as a test identity in the SAME call chain - it must never be logged, put in
 * a StepResult/Finding description, or returned via any DTO/controller.
 */
@Component
public class CredentialCrackService {

    public record CrackResult(boolean endpointFound, boolean bogusCredsAccepted, boolean cracked,
                              String discoveredLoginUrl, String usernameField, String passwordField,
                              String crackedUsername, String crackedPasswordForPersistOnly,
                              int attemptsMade, String detail) {
        static CrackResult notApplicable(String detail) {
            return new CrackResult(false, false, false, null, null, null, null, null, 0, detail);
        }
    }

    private static final int MAX_ATTEMPTS = 200;

    private final LoginFlowRunner loginFlowRunner;
    private final LoginEndpointDiscovery discovery;
    private final UsernameHarvester usernameHarvester;

    public CredentialCrackService(LoginFlowRunner loginFlowRunner, LoginEndpointDiscovery discovery,
                                  UsernameHarvester usernameHarvester) {
        this.loginFlowRunner = loginFlowRunner;
        this.discovery = discovery;
        this.usernameHarvester = usernameHarvester;
    }

    public CrackResult attempt(Target target) {
        if (target.getKind() == TargetKind.CIDR) {
            return CrackResult.notApplicable("Network ranges have no login to crack.");
        }

        var found = discovery.discover(target);
        if (found.bogusCredsAccepted()) {
            String sentinelPassword = "Zx9!Sentinel-" + UUID.randomUUID();
            return new CrackResult(true, true, true, found.loginUrl(), found.usernameField(), found.passwordField(),
                    "sentinelops-probe", sentinelPassword, 1, found.detail());
        }
        if (!found.endpointFound()) {
            return new CrackResult(false, false, false, null, null, null, null, null, 0, found.detail());
        }

        List<String> usernames = usernameHarvester.candidateUsernames(target.getId());
        int attempts = 0;
        for (String username : usernames) {
            // Non-persisted, in-memory only: a throwaway identity shape just so LoginFlowRunner can POST it.
            TestIdentity probe = new TestIdentity(UUID.randomUUID().toString(), target.getId(), "crack-probe",
                    found.loginUrl(), found.usernameField(), found.passwordField(), username, "unused",
                    "token", SessionType.HEADER_BEARER, null, null, "POST", "system");
            for (String password : AuthSessionChecks.COMMON_WEAK_PASSWORDS) {
                if (attempts >= MAX_ATTEMPTS) {
                    return new CrackResult(true, false, false, found.loginUrl(), found.usernameField(), found.passwordField(),
                            null, null, attempts,
                            "A login endpoint was found (" + found.loginUrl() + ") but the " + MAX_ATTEMPTS
                                    + "-attempt safety cap was reached before any common username/password combination worked.");
                }
                attempts++;
                var outcome = loginFlowRunner.attempt(probe, password);
                if (outcome.httpStatus() >= 200 && outcome.httpStatus() < 300) {
                    return new CrackResult(true, false, true, found.loginUrl(), found.usernameField(), found.passwordField(),
                            username, password, attempts,
                            "Cracked a login using a common username and a common weak password (checked " + attempts
                                    + " combination(s); the literal credential is not recorded here).");
                }
                if (AuthSessionChecks.looksLocked(outcome.httpStatus(), outcome.detail())) {
                    return new CrackResult(true, false, false, found.loginUrl(), found.usernameField(), found.passwordField(),
                            null, null, attempts,
                            "Stopped after " + attempts + " guess(es): the login endpoint returned a lockout/rate-limit-"
                                    + "looking response. The remaining common username/password combinations were not tried.");
                }
            }
        }
        return new CrackResult(true, false, false, found.loginUrl(), found.usernameField(), found.passwordField(),
                null, null, attempts,
                "A login endpoint was found (" + found.loginUrl() + ") but no common username/password combination "
                        + "(checked " + attempts + ") logged in.");
    }
}
