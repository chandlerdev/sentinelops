package com.sentinelops.service;

import com.sentinelops.entity.ScanCategory;
import com.sentinelops.entity.ScanMode;
import com.sentinelops.entity.Target;
import com.sentinelops.entity.TargetKind;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * "Run everything" button: chains the pieces that are safe to run fully automatically from just a target
 * and (optionally) one stored test identity. Scans run at whatever mode the signed authorization actually
 * permits (requesting ACTIVE auto-downgrades to PASSIVE when the authorization doesn't allow it; see
 * {@link ScanService#enqueue}). One step failing (e.g. TLS on a non-https target) never stops the rest —
 * every step's outcome is reported back, good or bad.
 * <p>When no identity is given (and the target isn't a network range), this now first tries a
 * zero-credential login crack ({@link LogicTestService#runCredentialCrack}) — guessing a common username
 * AND password against a discovered login endpoint, no prior credentials of any kind. A successful crack
 * auto-creates a test identity and cascades into the same identity-based steps below; a failed one sets
 * {@link Summary#needsCredentials()} so the caller can prompt the tester for a sample identity instead.</p>
 */
@Service
public class OrchestratorService {

    public record StepResult(String step, boolean ok, String detail) {}

    /** {@code needsCredentials} is true only when a zero-credential crack was attempted and failed - the
     *  caller (frontend) should then prompt for sample test credentials and re-run. */
    public record Summary(List<StepResult> steps, boolean needsCredentials, String autoCreatedIdentityId) {}

    private final TestIdentityService identityLookup;
    private final ScanService scans;
    private final LogicTestService logic;

    public OrchestratorService(TestIdentityService identityLookup, ScanService scans, LogicTestService logic) {
        this.identityLookup = identityLookup;
        this.scans = scans;
        this.logic = logic;
    }

    // Deliberately NOT @Transactional: each step below (scan enqueue, login test, auth checks) manages its
    // own transaction. Wrapping this method in one transaction would mean a single failing step (caught
    // here so the rest still runs) leaves the whole transaction marked rollback-only, and the eventual
    // commit throws UnexpectedRollbackException even though every exception was handled.
    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    public Summary runAll(String engagementId, String targetId, String identityId, String actor) {
        Target target = identityLookup.target(engagementId, targetId);
        List<StepResult> steps = new ArrayList<>();

        Map<ScanCategory, String> scanCategories = new LinkedHashMap<>();
        if (target.getKind() == TargetKind.CIDR) {
            scanCategories.put(ScanCategory.NETWORK, "NETWORK scan");
        } else {
            scanCategories.put(ScanCategory.WEB, "WEB scan");
            scanCategories.put(ScanCategory.API, "API scan");
            scanCategories.put(ScanCategory.TLS, "TLS scan");
        }
        for (var e : scanCategories.entrySet()) {
            try {
                var r = scans.requestScan(engagementId, targetId, e.getKey(), ScanMode.ACTIVE, actor);
                steps.add(new StepResult(e.getValue(), true,
                        "queued (" + r.effectiveMode() + "), " + r.scanRunIds().size() + " tool run(s)"));
            } catch (Exception ex) {
                steps.add(new StepResult(e.getValue(), false, ex.getMessage()));
            }
        }

        boolean needsCredentials = false;
        String autoCreatedIdentityId = null;

        if (identityId != null && !identityId.isBlank()) {
            runIdentitySteps(engagementId, targetId, identityId, actor, steps);
        } else if (target.getKind() == TargetKind.CIDR) {
            steps.add(new StepResult("Login / auth / default-creds checks", false,
                    "Skipped: network ranges have no login to test."));
        } else {
            // No identity given: try to crack the login from scratch (no stored credentials of any kind)
            // before giving up and asking the tester for a sample identity.
            LogicTestService.CrackCheckResult crack;
            try {
                crack = logic.runCredentialCrack(engagementId, targetId, actor);
            } catch (Exception ex) {
                steps.add(new StepResult("Zero-credential login crack", false, ex.getMessage()));
                crack = null;
            }
            if (crack != null) {
                if (crack.cracked()) {
                    autoCreatedIdentityId = crack.autoCreatedIdentityId();
                    steps.add(new StepResult("Zero-credential login crack", true,
                            (crack.bogusCredsAccepted()
                                    ? "CRITICAL: the login endpoint accepted arbitrary/made-up credentials - no "
                                            + "guessing was even needed. "
                                    : "Cracked a login using a common username and a common weak password (checked "
                                            + crack.attemptsMade() + " combination(s); the literal credential is not "
                                            + "recorded here). ")
                                    + "A test identity was auto-created so the checks below could run against it."));
                    runIdentitySteps(engagementId, targetId, autoCreatedIdentityId, actor, steps);
                } else {
                    needsCredentials = true;
                    steps.add(new StepResult("Zero-credential login crack", false, crack.detail()));
                }
            }
        }

        return new Summary(steps, needsCredentials, autoCreatedIdentityId);
    }

    private void runIdentitySteps(String engagementId, String targetId, String identityId, String actor,
                                  List<StepResult> steps) {
        try {
            var login = identityLookup.testLogin(engagementId, targetId, identityId, actor);
            steps.add(new StepResult("Login test", login.success(),
                    login.success() ? "logged in (session captured: " + login.sessionCaptured() + ")" : login.detail()));
        } catch (Exception ex) {
            steps.add(new StepResult("Login test", false, ex.getMessage()));
        }
        try {
            var auth = logic.runAuthChecks(engagementId, targetId, identityId, actor);
            steps.add(new StepResult("Auth/session + response-leak checks (AUTH-11/12/13)", true,
                    auth.vulnerableCount() + " confirmed finding(s) out of " + auth.checks().size() + " check(s)"));
        } catch (Exception ex) {
            steps.add(new StepResult("Auth/session + response-leak checks (AUTH-11/12/13)", false, ex.getMessage()));
        }
        try {
            var creds = logic.runDefaultCredentialCheck(engagementId, targetId, identityId, actor);
            steps.add(new StepResult("Default credentials check (NET-07)", true,
                    creds.vulnerableCount() + " confirmed finding(s) out of " + creds.checks().size() + " check(s)"));
        } catch (Exception ex) {
            steps.add(new StepResult("Default credentials check (NET-07)", false, ex.getMessage()));
        }
    }
}
