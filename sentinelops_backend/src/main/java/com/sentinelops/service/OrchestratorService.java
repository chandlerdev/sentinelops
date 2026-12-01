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
 * "Run everything" button: chains the pieces that are ALREADY safe to run fully automatically from just a
 * target and (optionally) one stored test identity — it does not invent or guess any endpoint. Scans run
 * at whatever mode the signed authorization actually permits (requesting ACTIVE auto-downgrades to PASSIVE
 * when the authorization doesn't allow it; see {@link ScanService#enqueue}). One step failing (e.g. TLS on
 * a non-https target) never stops the rest — every step's outcome is reported back, good or bad.
 */
@Service
public class OrchestratorService {

    public record StepResult(String step, boolean ok, String detail) {}
    public record Summary(List<StepResult> steps) {}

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

        if (identityId != null && !identityId.isBlank()) {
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
        } else {
            steps.add(new StepResult("Login / auth / default-creds checks", false,
                    "Skipped: no test identity given. Add one under \"Test identities\" to include login, "
                            + "AUTH-11/12/13 and default-credentials checks."));
        }

        return new Summary(steps);
    }
}
