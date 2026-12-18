package com.sentinelops.service;

import com.sentinelops.entity.ScanCategory;
import com.sentinelops.entity.ScanMode;
import com.sentinelops.entity.Target;
import com.sentinelops.entity.TargetKind;
import com.sentinelops.util.UrlTemplates;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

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
 * <p>Finally it runs the "safe tier" of checks that need no probe a tester configured by hand (see
 * {@link #runAutoDiscoveredChecks}): DNS hygiene always, and - only from what a separate "Browser recon"
 * crawl has already observed in real traffic - no-session auth-bypass, IDOR cross-account checks, and a
 * safe HTTP OPTIONS-based method-discovery check (METH-01) against every distinct URL seen, which reports
 * whether a URL first observed under GET also declares supporting POST/PUT/DELETE/PATCH WITHOUT ever
 * sending one of those methods for real.
 * Business-logic, registration, upload, privilege-escalation and OTP checks are deliberately NOT attempted
 * here: each needs a human judgment call recon traffic shape alone cannot make safely, so they stay manual
 * panels rather than risk polluting the report with a wrong guess.</p>
 */
@Service
public class OrchestratorService {

    public record StepResult(String step, boolean ok, String detail) {}

    /** {@code needsCredentials} is true only when a zero-credential crack was attempted and failed - the
     *  caller (frontend) should then prompt for sample test credentials and re-run. */
    public record Summary(List<StepResult> steps, boolean needsCredentials, String autoCreatedIdentityId) {}

    /** Sampling caps on the auto-discovered checks below - this sends real traffic to the live target, so
     *  "run everything" must never turn into an unbounded crawl-and-blast of every endpoint ever seen. */
    private static final int MAX_AUTO_AUTH_BYPASS = 8;
    private static final int MAX_AUTO_IDOR = 5;
    private static final int MAX_AUTO_METHOD_DISCOVERY = 15;

    private final TestIdentityService identityLookup;
    private final ScanService scans;
    private final LogicTestService logic;
    private final EndpointInventoryService inventory;
    private final AuthBypassProbeService authBypassProbes;
    private final IdorProbeService idorProbes;

    public OrchestratorService(TestIdentityService identityLookup, ScanService scans, LogicTestService logic,
                               EndpointInventoryService inventory, AuthBypassProbeService authBypassProbes,
                               IdorProbeService idorProbes) {
        this.identityLookup = identityLookup;
        this.scans = scans;
        this.logic = logic;
        this.inventory = inventory;
        this.authBypassProbes = authBypassProbes;
        this.idorProbes = idorProbes;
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

        runAutoDiscoveredChecks(engagementId, targetId, target, actor, steps);

        return new Summary(steps, needsCredentials, autoCreatedIdentityId);
    }

    /**
     * The "safe tier" of checks that need no probe the tester configured by hand: DNS hygiene (needs
     * nothing at all) and, from whatever the API inventory already holds (built by a separate "Browser
     * recon" crawl - this never triggers one itself), no-session auth-bypass and IDOR cross-account checks.
     * Both only ever use URLs/ids this platform has itself OBSERVED in real traffic - never a guessed one -
     * so a probe auto-created here is exactly as trustworthy as one a tester built by hand from the same
     * Inventory row. Deliberately NOT attempted here: business-logic, registration, upload, privilege-
     * escalation and OTP checks, which all need a human judgment call (which endpoint IS the checkout? which
     * one SHOULD be admin-only?) that guessing from traffic shape alone would get wrong often enough to
     * pollute the report - those stay manual panels, one click away from the Inventory where it applies.
     */
    private void runAutoDiscoveredChecks(String engagementId, String targetId, Target target, String actor,
                                         List<StepResult> steps) {
        if (target.getKind() == TargetKind.DOMAIN) {
            try {
                var dns = logic.runDnsHygieneCheck(engagementId, targetId, actor);
                steps.add(new StepResult("DNS hygiene (NET-09)", true,
                        dns.vulnerableCount() + " confirmed finding(s) out of " + dns.checks().size() + " check(s)"));
            } catch (Exception ex) {
                steps.add(new StepResult("DNS hygiene (NET-09)", false, ex.getMessage()));
            }
        }

        if (target.getKind() == TargetKind.CIDR) return; // the rest needs a crawlable web endpoint inventory

        List<EndpointInventoryService.View> inv;
        try {
            inv = inventory.list(engagementId, targetId);
        } catch (Exception ex) {
            steps.add(new StepResult("Auto-discovered endpoint checks", false,
                    "Could not read the API inventory: " + ex.getMessage()));
            return;
        }
        if (inv.isEmpty()) {
            steps.add(new StepResult("Auto-discovered endpoint checks (IDOR / no-session bypass)", false,
                    "Skipped: no recon crawl has discovered any endpoints for this target yet. Run \"Browser recon\" "
                            + "first, then \"Run everything\" again to pick these up."));
            return;
        }

        runAutoAuthBypass(engagementId, targetId, inv, actor, steps);
        runAutoIdorPairs(engagementId, targetId, inv, actor, steps);
        runAutoMethodDiscovery(engagementId, targetId, inv, actor, steps);
    }

    /** ACC-09 against every distinct-shaped, authenticated-looking endpoint the inventory holds (capped),
     *  reusing an already-auto-created probe on a later run instead of piling up duplicates. */
    private void runAutoAuthBypass(String engagementId, String targetId, List<EndpointInventoryService.View> inv,
                                   String actor, List<StepResult> steps) {
        Map<String, EndpointInventoryService.View> candidates = new LinkedHashMap<>();
        for (var e : inv) {
            if (!e.authIndicator()) continue;
            candidates.putIfAbsent(e.method() + " " + shapeKey(e), e);
        }
        if (candidates.isEmpty()) {
            steps.add(new StepResult("No-session auth-bypass checks (ACC-09, auto)", false,
                    "Skipped: no authenticated-looking endpoint has been discovered yet."));
            return;
        }

        Map<String, String> existingByUrl;
        try {
            existingByUrl = authBypassProbes.list(engagementId, targetId).stream()
                    .collect(Collectors.toMap(p -> p.method() + " " + p.url(), AuthBypassProbeService.View::id, (a, b) -> a));
        } catch (Exception ex) {
            existingByUrl = Map.of();
        }

        int ran = 0, vulnerable = 0, total = 0;
        for (var e : candidates.values()) {
            if (ran >= MAX_AUTO_AUTH_BYPASS) break;
            String sig = e.method() + " " + e.url();
            try {
                String probeId = existingByUrl.get(sig);
                if (probeId == null) {
                    var created = authBypassProbes.create(engagementId, targetId,
                            uniqueLabel("Auto no-session", ran), e.method(), e.url(), null, actor);
                    probeId = created.id();
                }
                var r = logic.runAuthBypassCheck(engagementId, targetId, probeId, actor);
                total += r.checks().size();
                vulnerable += r.vulnerableCount();
                ran++;
            } catch (Exception ex) {
                steps.add(new StepResult("No-session auth-bypass check: " + sig, false, ex.getMessage()));
            }
        }
        if (ran > 0) {
            steps.add(new StepResult("No-session auth-bypass checks (ACC-09, auto, " + ran + " endpoint(s) sampled)", true,
                    vulnerable + " confirmed finding(s) out of " + total + " check(s)"));
        }
    }

    /** ACC-01/05 for every URL shape the inventory has observed under at least TWO distinct identities -
     *  each one's own id, exactly as it was really seen in traffic, never a guess at the other's id. A
     *  shape only one identity has ever touched is skipped rather than invented. */
    private void runAutoIdorPairs(String engagementId, String targetId, List<EndpointInventoryService.View> inv,
                                  String actor, List<StepResult> steps) {
        Map<String, List<EndpointInventoryService.View>> byTemplate = new LinkedHashMap<>();
        for (var e : inv) {
            if (!"GET".equals(e.method()) || !e.resourceBased() || e.ownerIdentityId() == null) continue;
            String id = extractIdSegment(e.pathParams());
            String template = id == null ? null : UrlTemplates.buildIdTemplate(e.url(), id);
            if (template != null) byTemplate.computeIfAbsent(template, k -> new ArrayList<>()).add(e);
        }

        Map<String, String> existingByPair;
        try {
            existingByPair = idorProbes.list(engagementId, targetId).stream()
                    .collect(Collectors.toMap(p -> p.urlTemplate() + "|" + p.identityAId() + "|" + p.identityBId(),
                            IdorProbeService.View::id, (a, b) -> a));
        } catch (Exception ex) {
            existingByPair = Map.of();
        }

        int ran = 0, vulnerable = 0, total = 0;
        boolean hadResourceBasedGet = false;
        for (var entry : byTemplate.entrySet()) {
            hadResourceBasedGet = true;
            if (ran >= MAX_AUTO_IDOR) break;
            EndpointInventoryService.View a = null, b = null;
            for (var e : entry.getValue()) {
                if (a == null) a = e;
                else if (!e.ownerIdentityId().equals(a.ownerIdentityId())) { b = e; break; }
            }
            if (a == null || b == null) continue; // only one identity has ever touched this shape

            String template = entry.getKey();
            String idA = extractIdSegment(a.pathParams());
            String idB = extractIdSegment(b.pathParams());
            String pairKey = template + "|" + a.ownerIdentityId() + "|" + b.ownerIdentityId();
            try {
                String probeId = existingByPair.get(pairKey);
                if (probeId == null) {
                    var created = idorProbes.create(engagementId, targetId, uniqueLabel("Auto IDOR", ran), template,
                            "GET", null, a.ownerIdentityId(), idA, b.ownerIdentityId(), idB, actor);
                    probeId = created.id();
                }
                var r = logic.runIdorCheck(engagementId, targetId, probeId, actor);
                total += r.checks().size();
                vulnerable += r.vulnerableCount();
                ran++;
            } catch (Exception ex) {
                steps.add(new StepResult("IDOR auto-pair check: " + template, false, ex.getMessage()));
            }
        }
        if (ran > 0) {
            steps.add(new StepResult("IDOR cross-account checks (ACC-01/05, auto, " + ran + " endpoint shape(s))", true,
                    vulnerable + " confirmed finding(s) out of " + total + " check(s)"));
        } else if (hadResourceBasedGet) {
            steps.add(new StepResult("IDOR cross-account checks (ACC-01/05, auto)", false,
                    "Skipped: only one test identity's crawl has ever touched each resource-shaped endpoint. Run an "
                            + "authenticated recon crawl with a SECOND test identity to auto-pair an IDOR check next time, "
                            + "or use \"Suggest IDOR probe\" in the Inventory panel to configure one by hand."));
        }
    }

    /** METH-01 for every distinct URL the inventory holds (capped): a single safe HTTP OPTIONS request per
     *  URL - the HTTP spec defines OPTIONS as side-effect-free, so this never sends a real POST/PUT/DELETE,
     *  it only reports whether the server itself declares supporting one beyond the method recon observed. */
    private void runAutoMethodDiscovery(String engagementId, String targetId, List<EndpointInventoryService.View> inv,
                                        String actor, List<StepResult> steps) {
        Map<String, String> knownMethodByUrl = new LinkedHashMap<>();
        for (var e : inv) {
            knownMethodByUrl.putIfAbsent(e.url(), e.method());
        }
        if (knownMethodByUrl.isEmpty()) return;

        int ran = 0, flagged = 0;
        for (var entry : knownMethodByUrl.entrySet()) {
            if (ran >= MAX_AUTO_METHOD_DISCOVERY) break;
            try {
                var r = logic.runMethodDiscoveryCheck(engagementId, targetId, entry.getKey(), entry.getValue(), actor);
                ran++;
                if (!r.checks().isEmpty() && "NEEDS_MANUAL_REVIEW".equals(r.checks().get(0).verdict())) flagged++;
            } catch (Exception ex) {
                steps.add(new StepResult("HTTP method discovery: " + entry.getKey(), false, ex.getMessage()));
            }
        }
        if (ran > 0) {
            steps.add(new StepResult("HTTP method discovery (METH-01, auto, " + ran + " URL(s) sampled)", true,
                    flagged + " of " + ran + " URL(s) declared a state-changing method (POST/PUT/DELETE/PATCH) beyond "
                            + "the one observed during recon - never executed, only asked via a safe OPTIONS request."
                            + (flagged > 0 ? " Review the flagged endpoint(s) in Findings and manually test them with "
                                    + "the Access control / Business logic probes." : "")));
        }
    }

    private static String shapeKey(EndpointInventoryService.View e) {
        if (e.resourceBased()) {
            String id = extractIdSegment(e.pathParams());
            String template = id == null ? null : UrlTemplates.buildIdTemplate(e.url(), id);
            if (template != null) return template;
        }
        return e.url();
    }

    private static String extractIdSegment(String pathParams) {
        if (pathParams == null) return null; // stored as "id=<value>" by EndpointClassifier
        int eq = pathParams.indexOf('=');
        return eq < 0 ? null : pathParams.substring(eq + 1).trim();
    }

    private static final Set<Character> LABEL_SAFE = Set.of('-', '_', '.', ' ');

    /** A short, regex-valid, human-readable probe label; the trailing counter is enough to avoid a label
     *  CLASH within one run (probes don't need a globally unique label, just a valid one). */
    private static String uniqueLabel(String prefix, int counter) {
        String suffix = " " + java.time.LocalDate.now() + " #" + (counter + 1);
        String label = prefix + suffix;
        StringBuilder safe = new StringBuilder();
        for (char c : label.toCharArray()) {
            if (Character.isLetterOrDigit(c) || LABEL_SAFE.contains(c)) safe.append(c);
        }
        return safe.length() > 64 ? safe.substring(0, 64) : safe.toString();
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
