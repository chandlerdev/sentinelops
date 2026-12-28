package com.sentinelops.service;

import com.sentinelops.config.AppProperties;
import com.sentinelops.entity.*;
import com.sentinelops.repository.ScanRunRepository;
import com.sentinelops.service.logic.AuthBypassChecks;
import com.sentinelops.service.logic.AuthSessionChecks;
import com.sentinelops.service.logic.BusinessLogicChecks;
import com.sentinelops.service.logic.CredentialCrackService;
import com.sentinelops.service.logic.DefaultCredentialChecks;
import com.sentinelops.service.logic.DependencyChecks;
import com.sentinelops.service.logic.DnsHygieneChecks;
import com.sentinelops.service.logic.ErrorDisclosureChecks;
import com.sentinelops.service.logic.IdEnumChecks;
import com.sentinelops.service.logic.IdorChecks;
import com.sentinelops.service.logic.MethodDiscoveryChecks;
import com.sentinelops.service.logic.OtpChecks;
import com.sentinelops.service.logic.PrivEscChecks;
import com.sentinelops.service.logic.RegistrationChecks;
import com.sentinelops.service.logic.UploadChecks;
import com.sentinelops.service.logic.WebAttackChecks;
import com.sentinelops.service.scanner.NormalizedFinding;
import com.sentinelops.util.SecretBox;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * The logic-testing engine's run orchestrator (see PENTEST_COVERAGE_PLAN.md):
 *  - Phase 1 (A): auth/session checks (AUTH-11 JWT manipulation, AUTH-12 logout session reuse) for one
 *    stored test identity.
 *  - Phase 2 (D): the IDOR cross-access check (ACC-01 / ACC-05) for one stored probe pairing two identities.
 *
 * Both are gated more strictly than a plain scan, because they send genuinely intrusive traffic (forged
 * tokens, a real logout call, cross-account requests): the normal gate must allow WEB testing, AND the
 * signed authorization must allow both ACTIVE and authenticated testing, AND the admin's global
 * active-scanning switch must be on — the same conditions {@link ScanService#resolveMode} requires before
 * a real ACTIVE scan ever runs. Every result - VULNERABLE, NOT_VULNERABLE and NEEDS_MANUAL_REVIEW alike -
 * is stored as a Finding (see {@link #verdictRuleId}) so a tester can see, confirm or reject it and, once
 * confirmed, have it appear in a report as evidence the check was actually run.
 * <p>{@link #runMethodDiscoveryCheck} (METH-01) is the one exception to "intrusive traffic": it only ever
 * sends a single HTTP OPTIONS request, which the HTTP spec defines as safe/metadata-only, so it runs under
 * the plain passive gate - the same as DNS hygiene - and never sends a real POST/PUT/DELETE itself.</p>
 */
@Service
public class LogicTestService {

    public record CheckView(String checkId, String title, String verdict, String severity, String description) {
        static CheckView from(AuthSessionChecks.Result r) {
            return new CheckView(r.checkId(), r.title(), r.verdict().name(),
                    r.verdict() == AuthSessionChecks.Verdict.VULNERABLE ? r.severity().name() : null, r.description());
        }
        static CheckView fromIdor(IdorChecks.Result r) {
            return new CheckView(r.checkId(), r.title(), r.verdict().name(),
                    r.verdict() == IdorChecks.Verdict.VULNERABLE ? r.severity().name() : null, r.description());
        }
        static CheckView fromIdEnum(IdEnumChecks.Result r) {
            return new CheckView(r.checkId(), r.title(), r.verdict().name(),
                    r.verdict() == IdEnumChecks.Verdict.VULNERABLE ? r.severity().name() : null, r.description());
        }
        static CheckView fromUpload(UploadChecks.Result r) {
            return new CheckView(r.checkId(), r.title(), r.verdict().name(),
                    r.verdict() == UploadChecks.Verdict.VULNERABLE ? r.severity().name() : null, r.description());
        }
        static CheckView fromBusiness(BusinessLogicChecks.Result r) {
            return new CheckView(r.checkId(), r.title(), r.verdict().name(),
                    r.verdict() == BusinessLogicChecks.Verdict.VULNERABLE ? r.severity().name() : null, r.description());
        }
        static CheckView fromOtp(OtpChecks.Result r) {
            return new CheckView(r.checkId(), r.title(), r.verdict().name(),
                    r.verdict() == OtpChecks.Verdict.VULNERABLE ? r.severity().name() : null, r.description());
        }
        static CheckView fromDns(DnsHygieneChecks.Result r) {
            return new CheckView(r.checkId(), r.title(), r.verdict().name(),
                    r.verdict() == DnsHygieneChecks.Verdict.VULNERABLE ? r.severity().name() : null, r.description());
        }
        static CheckView fromDefaultCreds(DefaultCredentialChecks.Result r) {
            return new CheckView(r.checkId(), r.title(), r.verdict().name(),
                    r.verdict() == DefaultCredentialChecks.Verdict.VULNERABLE ? r.severity().name() : null, r.description());
        }
        static CheckView fromPrivEsc(PrivEscChecks.Result r) {
            return new CheckView(r.checkId(), r.title(), r.verdict().name(),
                    r.verdict() == PrivEscChecks.Verdict.VULNERABLE ? r.severity().name() : null, r.description());
        }
        static CheckView fromRegistration(RegistrationChecks.Result r) {
            return new CheckView(r.checkId(), r.title(), r.verdict().name(),
                    r.verdict() == RegistrationChecks.Verdict.VULNERABLE ? r.severity().name() : null, r.description());
        }
        static CheckView fromAuthBypass(AuthBypassChecks.Result r) {
            return new CheckView(r.checkId(), r.title(), r.verdict().name(),
                    r.verdict() == AuthBypassChecks.Verdict.VULNERABLE ? r.severity().name() : null, r.description());
        }
        static CheckView fromErrorDisclosure(ErrorDisclosureChecks.Result r) {
            return new CheckView(r.checkId(), r.title(), r.verdict().name(),
                    r.verdict() == ErrorDisclosureChecks.Verdict.VULNERABLE ? r.severity().name() : null, r.description());
        }
        static CheckView fromMethodDiscovery(MethodDiscoveryChecks.Result r) {
            return new CheckView(r.checkId(), r.title(), r.verdict().name(),
                    r.verdict() == MethodDiscoveryChecks.Verdict.VULNERABLE ? r.severity().name() : null, r.description());
        }
        static CheckView fromWebAttack(WebAttackChecks.Result r) {
            return new CheckView(r.checkId(), r.title(), r.verdict().name(),
                    r.verdict() == WebAttackChecks.Verdict.VULNERABLE ? r.severity().name() : null, r.description());
        }
        /** npm's own advisory database already confirms these; every entry is reported, never a 3-state guess. */
        static CheckView fromDependency(NormalizedFinding f) {
            return new CheckView("npm-advisory", f.title(), "VULNERABLE", f.severity().name(), f.description());
        }
    }

    public record RunResult(String scanRunId, List<CheckView> checks, int vulnerableCount) {}

    /** Result of a zero-credential crack attempt (see {@link #runCredentialCrack}). {@code detail} never
     *  contains the literal guessed credential - only {@code autoCreatedIdentityId} lets a caller act on it. */
    public record CrackCheckResult(boolean cracked, boolean bogusCredsAccepted, String autoCreatedIdentityId,
                                   int attemptsMade, String detail) {}

    /** Denies with a reason, or carries the gate's allowed result through to the caller. */
    private record Gate(AuthorizationGateService.GateResult result, String denyReason) {}

    private final TestIdentityService identityLookup;
    private final IdorProbeService idorProbes;
    private final IdEnumProbeService idEnumProbes;
    private final UploadProbeService uploadProbes;
    private final BusinessLogicProbeService businessProbes;
    private final OtpProbeService otpProbes;
    private final DependencyManifestService dependencyManifests;
    private final PrivEscProbeService privEscProbes;
    private final RegistrationProbeService registrationProbes;
    private final AuthBypassProbeService authBypassProbes;
    private final ErrorDisclosureProbeService errorDisclosureProbes;
    private final WebAttackProbeService webAttackProbes;
    private final AuthorizationGateService gate;
    private final SettingsService settings;
    private final AuthSessionChecks authChecks;
    private final IdorChecks idorChecks;
    private final IdEnumChecks idEnumChecks;
    private final UploadChecks uploadChecks;
    private final BusinessLogicChecks businessChecks;
    private final OtpChecks otpChecks;
    private final DnsHygieneChecks dnsHygieneChecks;
    private final DefaultCredentialChecks defaultCredentialChecks;
    private final DependencyChecks dependencyChecks;
    private final PrivEscChecks privEscChecks;
    private final RegistrationChecks registrationChecks;
    private final AuthBypassChecks authBypassChecks;
    private final ErrorDisclosureChecks errorDisclosureChecks;
    private final MethodDiscoveryChecks methodDiscoveryChecks;
    private final WebAttackChecks webAttackChecks;
    private final ScanExecutor scanExecutor;
    private final ScanRunRepository scanRuns;
    private final AuditService audit;
    private final AppProperties props;
    private final CredentialCrackService credentialCrackService;

    public LogicTestService(TestIdentityService identityLookup, IdorProbeService idorProbes,
                            IdEnumProbeService idEnumProbes, UploadProbeService uploadProbes,
                            BusinessLogicProbeService businessProbes, OtpProbeService otpProbes,
                            DependencyManifestService dependencyManifests,
                            PrivEscProbeService privEscProbes, RegistrationProbeService registrationProbes,
                            AuthBypassProbeService authBypassProbes, ErrorDisclosureProbeService errorDisclosureProbes,
                            WebAttackProbeService webAttackProbes,
                            AuthorizationGateService gate, SettingsService settings, AuthSessionChecks authChecks,
                            IdorChecks idorChecks, IdEnumChecks idEnumChecks, UploadChecks uploadChecks,
                            BusinessLogicChecks businessChecks,
                            OtpChecks otpChecks, DnsHygieneChecks dnsHygieneChecks,
                            DefaultCredentialChecks defaultCredentialChecks, DependencyChecks dependencyChecks,
                            PrivEscChecks privEscChecks, RegistrationChecks registrationChecks,
                            AuthBypassChecks authBypassChecks, ErrorDisclosureChecks errorDisclosureChecks,
                            MethodDiscoveryChecks methodDiscoveryChecks, WebAttackChecks webAttackChecks,
                            ScanExecutor scanExecutor, ScanRunRepository scanRuns, AuditService audit, AppProperties props,
                            CredentialCrackService credentialCrackService) {
        this.identityLookup = identityLookup;
        this.idorProbes = idorProbes;
        this.idEnumProbes = idEnumProbes;
        this.uploadProbes = uploadProbes;
        this.businessProbes = businessProbes;
        this.otpProbes = otpProbes;
        this.dependencyManifests = dependencyManifests;
        this.privEscProbes = privEscProbes;
        this.registrationProbes = registrationProbes;
        this.authBypassProbes = authBypassProbes;
        this.errorDisclosureProbes = errorDisclosureProbes;
        this.webAttackProbes = webAttackProbes;
        this.gate = gate;
        this.settings = settings;
        this.authChecks = authChecks;
        this.idorChecks = idorChecks;
        this.idEnumChecks = idEnumChecks;
        this.uploadChecks = uploadChecks;
        this.businessChecks = businessChecks;
        this.otpChecks = otpChecks;
        this.dnsHygieneChecks = dnsHygieneChecks;
        this.defaultCredentialChecks = defaultCredentialChecks;
        this.dependencyChecks = dependencyChecks;
        this.privEscChecks = privEscChecks;
        this.registrationChecks = registrationChecks;
        this.authBypassChecks = authBypassChecks;
        this.errorDisclosureChecks = errorDisclosureChecks;
        this.methodDiscoveryChecks = methodDiscoveryChecks;
        this.webAttackChecks = webAttackChecks;
        this.scanExecutor = scanExecutor;
        this.scanRuns = scanRuns;
        this.audit = audit;
        this.props = props;
        this.credentialCrackService = credentialCrackService;
    }

    private Gate checkIntrusiveGate(String engagementId, String targetId) {
        var result = gate.evaluate(engagementId, targetId, ScanCategory.WEB, Instant.now());
        if (!result.allowed()) return new Gate(result, result.reason());
        if (!result.authorization().isAllowAuthenticated()) return new Gate(result, "the signed authorization does not allow authenticated testing.");
        if (!result.authorization().isAllowActive()) return new Gate(result, "the signed authorization does not allow ACTIVE testing.");
        if (!settings.isActiveScanningEnabled()) return new Gate(result, "active scanning is switched off (Settings).");
        return new Gate(result, null);
    }

    private ScanRun newRun(String engagementId, String targetId, String authorizationId, Target target,
                           List<String> addresses, String tool, ScanCategory category, ScanMode mode) {
        ScanRun run = new ScanRun(UUID.randomUUID().toString(), engagementId, authorizationId,
                target.getTechnology(), target.getValue(), mode, tool);
        run.setTargetId(targetId);
        run.setCategory(category);
        run.setPurpose("LOGIC_TEST");
        run.setResolvedAddresses(String.join(",", addresses));
        run.setStartedAt(Instant.now());
        return run;
    }

    private void finishRun(ScanRun run, Target target, String tool, ScanMode mode, List<NormalizedFinding> toRecord,
                           String actor, String auditAction, String auditDetail) {
        scanRuns.save(run); // the finding's scan_run_id FK needs a real row to point at before ingest() runs
        int added = scanExecutor.ingest(run, target, tool, mode, toRecord);
        run.setFindingCount(toRecord.size());
        run.setStatus(ScanStatus.COMPLETED);
        run.setEndedAt(Instant.now());
        scanRuns.save(run);
        audit.record(actor, auditAction, "Target", target.getId(), auditDetail + " new=" + added);
    }

    /**
     * Every check result - VULNERABLE, NOT_VULNERABLE and NEEDS_MANUAL_REVIEW alike - is recorded as a
     * Finding so a tester can see and confirm/reject it, and so a confirmed "not vulnerable"/"needs review"
     * result can be included in a report as evidence the check was actually run. A verdict suffix is added
     * to the ruleId for the non-vulnerable cases (never for VULNERABLE, to keep existing fingerprints
     * stable) so that if a later run finds the SAME check newly vulnerable, it is fingerprinted as a brand
     * new Finding rather than silently folding into - and being hidden behind - a stale "not vulnerable"
     * record for the same checkId/location.
     */
    private static String verdictRuleId(String prefix, String checkId, Enum<?> verdict) {
        String id = prefix + checkId.toLowerCase();
        return "VULNERABLE".equals(verdict.name()) ? id : id + "-" + verdict.name().toLowerCase();
    }

    private static String verdictTitle(Enum<?> verdict, String title) {
        return switch (verdict.name()) {
            case "NEEDS_MANUAL_REVIEW" -> "[Needs manual review] " + title;
            case "NOT_VULNERABLE" -> "[Not vulnerable - tested] " + title;
            default -> title;
        };
    }

    private static String verdictDescription(Enum<?> verdict, String description) {
        if (description != null) return description;
        return switch (verdict.name()) {
            case "NOT_VULNERABLE" -> "This check ran and found no evidence of the issue.";
            case "NEEDS_MANUAL_REVIEW" -> "Automated testing could not confirm this either way; a tester must review it manually.";
            default -> null;
        };
    }

    private static String verdictRemediation(Enum<?> verdict, String remediation) {
        if (remediation != null) return remediation;
        return switch (verdict.name()) {
            case "NOT_VULNERABLE" -> "No action needed.";
            case "NEEDS_MANUAL_REVIEW" -> "Have a tester manually verify this before it is treated as a confirmed finding.";
            default -> null;
        };
    }

    private static String verdictLocation(String label, String location) {
        return location == null ? label : label + " @ " + location;
    }

    /**
     * OTP / email-verification probe (OTP-01 response leak, OTP-02 wrong-code acceptance, OTP-03 reuse,
     * OTP-04 expiry). Reuse/expiry only run when a code is captured from the probe's own send-OTP response -
     * never by guessing, and never via a third-party inbox.
     */
    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public RunResult runOtpCheck(String engagementId, String targetId, String probeId, String actor) {
        Target target = identityLookup.target(engagementId, targetId);
        OtpProbe p = otpProbes.probe(targetId, probeId);

        var g = checkIntrusiveGate(engagementId, targetId);
        if (g.denyReason() != null) {
            audit.record(actor, "logic.otp_check", "Target", targetId, "probe=" + p.getLabel() + " denied: " + g.denyReason());
            throw new AccessDeniedException("Not permitted: " + g.denyReason());
        }

        List<OtpChecks.Result> raw = otpChecks.checkAll(p.getSendOtpUrl(), p.getSendOtpMethod(), p.getSendOtpBodyTemplate(),
                p.getVerifyOtpUrl(), p.getVerifyOtpMethod(), p.getVerifyOtpBodyTemplate(), p.getExpiryWaitSeconds());

        List<NormalizedFinding> toRecord = raw.stream()
                .map(r -> new NormalizedFinding(verdictRuleId("otp-", r.checkId(), r.verdict()), verdictTitle(r.verdict(), r.title()),
                        r.severity(), verdictLocation(p.getLabel(), r.location()), verdictDescription(r.verdict(), r.description()),
                        verdictRemediation(r.verdict(), r.remediation()), null))
                .toList();
        long vulnerableCount = raw.stream().filter(r -> r.verdict() == OtpChecks.Verdict.VULNERABLE).count();

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "otp-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "otp-logic", ScanMode.ACTIVE, toRecord, actor, "logic.otp_check",
                "probe=" + p.getLabel() + " checks=" + raw.size() + " vulnerable=" + vulnerableCount);

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromOtp).toList(), (int) vulnerableCount);
    }

    /** DNS checks reach no application endpoint at all, so they run under the plain (non-intrusive) gate. */
    private AuthorizationGateService.GateResult requirePassiveGate(String engagementId, String targetId,
                                                                   ScanCategory category, String actor,
                                                                   String auditAction, String auditDetail) {
        var result = gate.evaluate(engagementId, targetId, category, Instant.now());
        if (!result.allowed()) {
            audit.record(actor, auditAction, "Target", targetId, auditDetail + " denied: " + result.reason());
            throw new AccessDeniedException("Not permitted: " + result.reason());
        }
        return result;
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public RunResult runAuthChecks(String engagementId, String targetId, String identityId, String actor) {
        Target target = identityLookup.target(engagementId, targetId);
        TestIdentity identity = identityLookup.identity(targetId, identityId);

        var g = checkIntrusiveGate(engagementId, targetId);
        if (g.denyReason() != null) {
            audit.record(actor, "logic.auth_checks", "Target", targetId, "identity=" + identity.getLabel() + " denied: " + g.denyReason());
            throw new AccessDeniedException("Not permitted: " + g.denyReason());
        }

        String password = new SecretBox(props.getSecurity().getSecretKey()).decrypt(identity.getEncPassword());
        List<AuthSessionChecks.Result> raw = new ArrayList<>();
        raw.add(authChecks.checkLockout(identity, password));
        raw.add(authChecks.checkWeakPassword(identity));
        raw.add(authChecks.checkLogoutSessionReuse(identity, password));
        raw.addAll(authChecks.checkJwt(identity, password));
        raw.add(authChecks.checkResponseLeak(identity, password));

        List<NormalizedFinding> toRecord = raw.stream()
                .map(r -> new NormalizedFinding(verdictRuleId("auth-", r.checkId(), r.verdict()), verdictTitle(r.verdict(), r.title()),
                        r.severity(), verdictLocation(identity.getLabel(), r.location()), verdictDescription(r.verdict(), r.description()),
                        verdictRemediation(r.verdict(), r.remediation()), null))
                .toList();
        long vulnerableCount = raw.stream().filter(r -> r.verdict() == AuthSessionChecks.Verdict.VULNERABLE).count();

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "auth-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "auth-logic", ScanMode.ACTIVE, toRecord, actor, "logic.auth_checks",
                "identity=" + identity.getLabel() + " checks=" + raw.size() + " vulnerable=" + vulnerableCount);

        return new RunResult(run.getId(), raw.stream().map(CheckView::from).toList(), (int) vulnerableCount);
    }

    /**
     * Zero-credential login crack: no stored test identity is used or required. Discovers a plausible login
     * endpoint and tries a bounded list of common usernames x common weak passwords against it (see
     * {@link CredentialCrackService}). On success, auto-creates a {@link TestIdentity} from the cracked
     * pair so the caller (the "Run all" orchestrator) can immediately cascade into the identity-based
     * checks. Gated exactly like every other intrusive check here - it sends real login traffic.
     */
    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public CrackCheckResult runCredentialCrack(String engagementId, String targetId, String actor) {
        Target target = identityLookup.target(engagementId, targetId);

        var g = checkIntrusiveGate(engagementId, targetId);
        if (g.denyReason() != null) {
            audit.record(actor, "logic.credential_crack", "Target", targetId, "denied: " + g.denyReason());
            throw new AccessDeniedException("Not permitted: " + g.denyReason());
        }

        var crack = credentialCrackService.attempt(target);
        if (!crack.cracked()) {
            audit.record(actor, "logic.credential_crack", "Target", targetId,
                    "no login cracked, attempts=" + crack.attemptsMade());
            return new CrackCheckResult(false, false, null, crack.attemptsMade(), crack.detail());
        }

        var identity = identityLookup.create(engagementId, targetId, "Auto-cracked " + java.time.LocalDate.now(),
                crack.discoveredLoginUrl(), crack.usernameField(), crack.passwordField(), crack.crackedUsername(),
                crack.crackedPasswordForPersistOnly(), null, SessionType.HEADER_BEARER, null, null, null,
                null, null, null, null, actor);

        NormalizedFinding finding;
        if (crack.bogusCredsAccepted()) {
            finding = new NormalizedFinding("acc-crack-bogus", "Login accepts arbitrary / made-up credentials",
                    Severity.CRITICAL, crack.discoveredLoginUrl(), crack.detail(),
                    "Reject any login attempt whose credentials do not match a real account; never return a 2xx "
                            + "response (or a session/token) for an unknown username or a wrong password.", null);
        } else if (crack.credentialsLeakedViaResponse()) {
            finding = new NormalizedFinding("acc-crack-leaked-pair",
                    "A working credential pair was found exposed in an unauthenticated API response",
                    Severity.CRITICAL, crack.discoveredLoginUrl(), crack.detail(),
                    "Never return a password/secret field in any API response, authenticated or not; audit every "
                            + "user/profile/account endpoint for over-serialization, and rotate the exposed credential.", null);
        } else {
            finding = new NormalizedFinding("acc-crack-weak", "Login crackable with no prior knowledge (username and password both guessed)",
                    Severity.CRITICAL, crack.discoveredLoginUrl(), crack.detail(),
                    "Enforce account lockout/rate-limiting on the login endpoint, reject common/breached passwords, "
                            + "and avoid predictable default/admin-style usernames so credentials cannot be guessed "
                            + "from a short, well-known list with no prior reconnaissance.", null);
        }

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(),
                "credential-crack", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "credential-crack", ScanMode.ACTIVE, List.of(finding), actor, "logic.credential_crack",
                "cracked a login, identity=" + identity.id() + " attempts=" + crack.attemptsMade());

        return new CrackCheckResult(true, crack.bogusCredsAccepted(), identity.id(), crack.attemptsMade(), crack.detail());
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public RunResult runIdorCheck(String engagementId, String targetId, String probeId, String actor) {
        Target target = identityLookup.target(engagementId, targetId);
        IdorProbe p = idorProbes.probe(targetId, probeId);
        TestIdentity a = identityLookup.identity(targetId, p.getIdentityAId());
        TestIdentity b = identityLookup.identity(targetId, p.getIdentityBId());

        var g = checkIntrusiveGate(engagementId, targetId);
        if (g.denyReason() != null) {
            audit.record(actor, "logic.idor_check", "Target", targetId, "probe=" + p.getLabel() + " denied: " + g.denyReason());
            throw new AccessDeniedException("Not permitted: " + g.denyReason());
        }

        SecretBox box = new SecretBox(props.getSecurity().getSecretKey());
        String pwA = box.decrypt(a.getEncPassword());
        String pwB = box.decrypt(b.getEncPassword());
        List<IdorChecks.Result> raw = idorChecks.checkCrossAccess(a, pwA, p.getResourceIdA(), b, pwB, p.getResourceIdB(),
                p.getUrlTemplate(), p.getMethod(), p.getBodyTemplate());

        List<NormalizedFinding> toRecord = raw.stream()
                .map(r -> new NormalizedFinding(verdictRuleId("idor-", r.checkId(), r.verdict()), verdictTitle(r.verdict(), r.title()),
                        r.severity(), verdictLocation(p.getLabel(), r.location()), verdictDescription(r.verdict(), r.description()),
                        verdictRemediation(r.verdict(), r.remediation()), null))
                .toList();
        long vulnerableCount = raw.stream().filter(r -> r.verdict() == IdorChecks.Verdict.VULNERABLE).count();

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "idor-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "idor-logic", ScanMode.ACTIVE, toRecord, actor, "logic.idor_check",
                "probe=" + p.getLabel() + " checks=" + raw.size() + " vulnerable=" + vulnerableCount);

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromIdor).toList(), (int) vulnerableCount);
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public RunResult runIdEnumCheck(String engagementId, String targetId, String probeId, String actor) {
        Target target = identityLookup.target(engagementId, targetId);
        IdEnumProbe p = idEnumProbes.probe(targetId, probeId);
        TestIdentity identity = identityLookup.identity(targetId, p.getIdentityId());

        var g = checkIntrusiveGate(engagementId, targetId);
        if (g.denyReason() != null) {
            audit.record(actor, "logic.id_enum_check", "Target", targetId, "probe=" + p.getLabel() + " denied: " + g.denyReason());
            throw new AccessDeniedException("Not permitted: " + g.denyReason());
        }

        SecretBox box = new SecretBox(props.getSecurity().getSecretKey());
        String pw = box.decrypt(identity.getEncPassword());
        IdEnumChecks.Result r = idEnumChecks.checkSequentialIds(identity, pw, p.getIdPath(), p.getUrlTemplate(), p.getIdRange());
        List<IdEnumChecks.Result> raw = List.of(r);

        List<NormalizedFinding> toRecord = List.of(new NormalizedFinding(verdictRuleId("idenum-", r.checkId(), r.verdict()),
                verdictTitle(r.verdict(), r.title()), r.severity(), verdictLocation(p.getLabel(), r.location()),
                verdictDescription(r.verdict(), r.description()), verdictRemediation(r.verdict(), r.remediation()), null));
        int vulnerableCount = r.verdict() == IdEnumChecks.Verdict.VULNERABLE ? 1 : 0;

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "idenum-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "idenum-logic", ScanMode.ACTIVE, toRecord, actor, "logic.id_enum_check",
                "probe=" + p.getLabel() + " checks=" + raw.size() + " vulnerable=" + vulnerableCount);

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromIdEnum).toList(), vulnerableCount);
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public RunResult runUploadCheck(String engagementId, String targetId, String probeId, String actor) {
        Target target = identityLookup.target(engagementId, targetId);
        UploadProbe p = uploadProbes.probe(targetId, probeId);
        TestIdentity identity = p.getIdentityId() == null ? null : identityLookup.identity(targetId, p.getIdentityId());

        var g = checkIntrusiveGate(engagementId, targetId);
        if (g.denyReason() != null) {
            audit.record(actor, "logic.upload_check", "Target", targetId, "probe=" + p.getLabel() + " denied: " + g.denyReason());
            throw new AccessDeniedException("Not permitted: " + g.denyReason());
        }

        String password = identity == null ? null : new SecretBox(props.getSecurity().getSecretKey()).decrypt(identity.getEncPassword());
        List<UploadChecks.Result> raw = new ArrayList<>(uploadChecks.checkExtensionBypass(identity, password, p.getUploadUrl(),
                p.getFieldName(), p.getRetrievalUrlTemplate()));
        raw.add(uploadChecks.checkRceConfirmation(identity, password, p.getUploadUrl(), p.getFieldName(), p.getRetrievalUrlTemplate()));

        List<NormalizedFinding> toRecord = raw.stream()
                .map(r -> new NormalizedFinding(verdictRuleId("upload-", r.checkId(), r.verdict()), verdictTitle(r.verdict(), r.title()),
                        r.severity(), verdictLocation(p.getLabel(), r.location()), verdictDescription(r.verdict(), r.description()),
                        verdictRemediation(r.verdict(), r.remediation()), null))
                .toList();
        long vulnerableCount = raw.stream().filter(r -> r.verdict() == UploadChecks.Verdict.VULNERABLE).count();

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "upload-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "upload-logic", ScanMode.ACTIVE, toRecord, actor, "logic.upload_check",
                "probe=" + p.getLabel() + " checks=" + raw.size() + " vulnerable=" + vulnerableCount);

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromUpload).toList(), (int) vulnerableCount);
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public RunResult runBusinessLogicCheck(String engagementId, String targetId, String probeId, String actor) {
        Target target = identityLookup.target(engagementId, targetId);
        BusinessLogicProbe p = businessProbes.probe(targetId, probeId);
        TestIdentity identity = p.getIdentityId() == null ? null : identityLookup.identity(targetId, p.getIdentityId());

        var g = checkIntrusiveGate(engagementId, targetId);
        if (g.denyReason() != null) {
            audit.record(actor, "logic.business_check", "Target", targetId, "probe=" + p.getLabel() + " denied: " + g.denyReason());
            throw new AccessDeniedException("Not permitted: " + g.denyReason());
        }

        String password = identity == null ? null : new SecretBox(props.getSecurity().getSecretKey()).decrypt(identity.getEncPassword());
        List<BusinessLogicChecks.Result> raw = businessChecks.checkAll(identity, password, p.getRequestUrl(),
                p.getHttpMethod(), p.getBodyTemplate(), p.getTamperedField(), p.getTamperedValue(), p.getConcurrency());

        List<NormalizedFinding> toRecord = raw.stream()
                .map(r -> new NormalizedFinding(verdictRuleId("biz-", r.checkId(), r.verdict()), verdictTitle(r.verdict(), r.title()),
                        r.severity(), verdictLocation(p.getLabel(), r.location()), verdictDescription(r.verdict(), r.description()),
                        verdictRemediation(r.verdict(), r.remediation()), null))
                .toList();
        long vulnerableCount = raw.stream().filter(r -> r.verdict() == BusinessLogicChecks.Verdict.VULNERABLE).count();

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "biz-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "biz-logic", ScanMode.ACTIVE, toRecord, actor, "logic.business_check",
                "probe=" + p.getLabel() + " checks=" + raw.size() + " vulnerable=" + vulnerableCount);

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromBusiness).toList(), (int) vulnerableCount);
    }

    /** Phase 5 (NET-09): SPF/DMARC hygiene. Passive - only DNS is read, nothing is sent to the target's app. */
    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public RunResult runDnsHygieneCheck(String engagementId, String targetId, String actor) {
        Target target = identityLookup.target(engagementId, targetId);
        if (target.getKind() != TargetKind.DOMAIN) {
            throw new IllegalArgumentException("DNS hygiene checks need a domain target, not an IP or range.");
        }
        var result = requirePassiveGate(engagementId, targetId, ScanCategory.NETWORK, actor,
                "logic.dns_hygiene", "domain=" + target.getValue());

        List<DnsHygieneChecks.Result> raw = dnsHygieneChecks.check(target.getValue());
        List<NormalizedFinding> toRecord = raw.stream()
                .map(r -> new NormalizedFinding(verdictRuleId("dns-", r.checkId(), r.verdict()), verdictTitle(r.verdict(), r.title()),
                        r.severity(), r.location(), verdictDescription(r.verdict(), r.description()),
                        verdictRemediation(r.verdict(), r.remediation()), null))
                .toList();
        long vulnerableCount = raw.stream().filter(r -> r.verdict() == DnsHygieneChecks.Verdict.VULNERABLE).count();

        ScanRun run = newRun(engagementId, targetId, result.authorization().getId(), target, result.addresses(),
                "dns-hygiene", ScanCategory.NETWORK, ScanMode.PASSIVE);
        finishRun(run, target, "dns-hygiene", ScanMode.PASSIVE, toRecord, actor, "logic.dns_hygiene",
                "domain=" + target.getValue() + " checks=" + raw.size() + " vulnerable=" + vulnerableCount);

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromDns).toList(), (int) vulnerableCount);
    }

    /**
     * Phase 5 (NET-07): tries a short list of well-known default credential pairs against an existing test
     * identity's login shape (its OWN stored username/password are ignored). Gated like the other intrusive
     * checks, because this sends real login attempts.
     */
    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public RunResult runDefaultCredentialCheck(String engagementId, String targetId, String identityId, String actor) {
        Target target = identityLookup.target(engagementId, targetId);
        TestIdentity shape = identityLookup.identity(targetId, identityId);

        var g = checkIntrusiveGate(engagementId, targetId);
        if (g.denyReason() != null) {
            audit.record(actor, "logic.default_creds", "Target", targetId, "identity=" + shape.getLabel() + " denied: " + g.denyReason());
            throw new AccessDeniedException("Not permitted: " + g.denyReason());
        }

        DefaultCredentialChecks.Result r = defaultCredentialChecks.check(shape);
        List<NormalizedFinding> toRecord = List.of(new NormalizedFinding(verdictRuleId("net-", r.checkId(), r.verdict()),
                verdictTitle(r.verdict(), r.title()), r.severity(), verdictLocation(shape.getLabel(), r.location()),
                verdictDescription(r.verdict(), r.description()), verdictRemediation(r.verdict(), r.remediation()), null));
        int vulnerableCount = r.verdict() == DefaultCredentialChecks.Verdict.VULNERABLE ? 1 : 0;

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(),
                "default-creds", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "default-creds", ScanMode.ACTIVE, toRecord, actor, "logic.default_creds",
                "identity=" + shape.getLabel() + " vulnerable=" + vulnerableCount);

        return new RunResult(run.getId(), List.of(CheckView.fromDefaultCreds(r)), vulnerableCount);
    }

    /**
     * Phase 6 (L: dependency / SCA scanning): runs "npm audit" against an uploaded package-lock.json. This
     * never touches the target's own infrastructure - only the public npm registry's advisory data - so it
     * runs under the plain non-intrusive gate (WEB category), the same as the DNS hygiene check.
     */
    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public RunResult runDependencyCheck(String engagementId, String targetId, String manifestId, String actor) {
        Target target = dependencyManifests.target(engagementId, targetId);
        DependencyManifest m = dependencyManifests.manifest(targetId, manifestId);

        var result = requirePassiveGate(engagementId, targetId, ScanCategory.WEB, actor,
                "logic.dependency_check", "manifest=" + m.getLabel());

        List<NormalizedFinding> toRecord;
        try {
            toRecord = dependencyChecks.check(m.getManifestContent());
        } catch (Exception ex) {
            audit.record(actor, "logic.dependency_check", "Target", targetId,
                    "manifest=" + m.getLabel() + " failed: " + ex.getClass().getSimpleName());
            throw new IllegalStateException("The dependency scan could not run: " + ex.getClass().getSimpleName()
                    + ". Check that npm is installed on the server.");
        }

        ScanRun run = newRun(engagementId, targetId, result.authorization().getId(), target, result.addresses(),
                "dependency-scan", ScanCategory.WEB, ScanMode.PASSIVE);
        finishRun(run, target, "dependency-scan", ScanMode.PASSIVE, toRecord, actor, "logic.dependency_check",
                "manifest=" + m.getLabel() + " findings=" + toRecord.size());

        return new RunResult(run.getId(), toRecord.stream().map(CheckView::fromDependency).toList(), toRecord.size());
    }

    /**
     * ACC-02 (vertical privilege escalation) / ACC-08 (HTTP method tampering): a lower-privileged test
     * identity's session is sent to a URL/method the tester asserts is role-restricted.
     */
    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public RunResult runPrivEscCheck(String engagementId, String targetId, String probeId, String actor) {
        Target target = identityLookup.target(engagementId, targetId);
        PrivEscProbe p = privEscProbes.probe(targetId, probeId);
        TestIdentity identity = identityLookup.identity(targetId, p.getIdentityId());

        var g = checkIntrusiveGate(engagementId, targetId);
        if (g.denyReason() != null) {
            audit.record(actor, "logic.priv_esc_check", "Target", targetId, "probe=" + p.getLabel() + " denied: " + g.denyReason());
            throw new AccessDeniedException("Not permitted: " + g.denyReason());
        }

        String password = new SecretBox(props.getSecurity().getSecretKey()).decrypt(identity.getEncPassword());
        List<PrivEscChecks.Result> raw = privEscChecks.checkRoleGatedAccess(identity, password, p.getMethod(), p.getUrl(), p.getBodyTemplate());

        List<NormalizedFinding> toRecord = raw.stream()
                .map(r -> new NormalizedFinding(verdictRuleId("privesc-", r.checkId(), r.verdict()), verdictTitle(r.verdict(), r.title()),
                        r.severity(), verdictLocation(p.getLabel(), r.location()), verdictDescription(r.verdict(), r.description()),
                        verdictRemediation(r.verdict(), r.remediation()), null))
                .toList();
        long vulnerableCount = raw.stream().filter(r -> r.verdict() == PrivEscChecks.Verdict.VULNERABLE).count();

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "privesc-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "privesc-logic", ScanMode.ACTIVE, toRecord, actor, "logic.priv_esc_check",
                "probe=" + p.getLabel() + " checks=" + raw.size() + " vulnerable=" + vulnerableCount);

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromPrivEsc).toList(), (int) vulnerableCount);
    }

    /**
     * Category B (REG-01 duplicate email, REG-02 response leak, REG-03 mass assignment). No test identity
     * is involved - this registers its own throwaway account(s) against the configured registration endpoint.
     */
    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public RunResult runRegistrationCheck(String engagementId, String targetId, String probeId, String actor) {
        Target target = registrationProbes.target(engagementId, targetId);
        RegistrationProbe p = registrationProbes.probe(targetId, probeId);

        var g = checkIntrusiveGate(engagementId, targetId);
        if (g.denyReason() != null) {
            audit.record(actor, "logic.registration_check", "Target", targetId, "probe=" + p.getLabel() + " denied: " + g.denyReason());
            throw new AccessDeniedException("Not permitted: " + g.denyReason());
        }

        List<RegistrationChecks.Result> raw = registrationChecks.checkAll(p.getRegisterUrl(), p.getMethod(), p.getBodyTemplate());

        List<NormalizedFinding> toRecord = raw.stream()
                .map(r -> new NormalizedFinding(verdictRuleId("reg-", r.checkId(), r.verdict()), verdictTitle(r.verdict(), r.title()),
                        r.severity(), verdictLocation(p.getLabel(), r.location()), verdictDescription(r.verdict(), r.description()),
                        verdictRemediation(r.verdict(), r.remediation()), null))
                .toList();
        long vulnerableCount = raw.stream().filter(r -> r.verdict() == RegistrationChecks.Verdict.VULNERABLE).count();

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "registration-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "registration-logic", ScanMode.ACTIVE, toRecord, actor, "logic.registration_check",
                "probe=" + p.getLabel() + " checks=" + raw.size() + " vulnerable=" + vulnerableCount);

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromRegistration).toList(), (int) vulnerableCount);
    }

    /**
     * ACC-09: a URL/method the tester asserts should require login is called with NO auth header/cookie at
     * all, modelled on a real pentest finding where an internal auth-check endpoint was fully reachable
     * with no session.
     */
    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public RunResult runAuthBypassCheck(String engagementId, String targetId, String probeId, String actor) {
        Target target = authBypassProbes.target(engagementId, targetId);
        AuthBypassProbe p = authBypassProbes.probe(targetId, probeId);

        var g = checkIntrusiveGate(engagementId, targetId);
        if (g.denyReason() != null) {
            audit.record(actor, "logic.auth_bypass_check", "Target", targetId, "probe=" + p.getLabel() + " denied: " + g.denyReason());
            throw new AccessDeniedException("Not permitted: " + g.denyReason());
        }

        AuthBypassChecks.Result raw = authBypassChecks.checkNoSessionAccess(p.getMethod(), p.getUrl(), p.getBodyTemplate());

        List<NormalizedFinding> toRecord = List.of(new NormalizedFinding(verdictRuleId("authbypass-", raw.checkId(), raw.verdict()),
                verdictTitle(raw.verdict(), raw.title()), raw.severity(), verdictLocation(p.getLabel(), raw.location()),
                verdictDescription(raw.verdict(), raw.description()), verdictRemediation(raw.verdict(), raw.remediation()), null));
        int vulnerableCount = raw.verdict() == AuthBypassChecks.Verdict.VULNERABLE ? 1 : 0;

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "authbypass-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "authbypass-logic", ScanMode.ACTIVE, toRecord, actor, "logic.auth_bypass_check",
                "probe=" + p.getLabel() + " vulnerable=" + vulnerableCount);

        return new RunResult(run.getId(), List.of(CheckView.fromAuthBypass(raw)), vulnerableCount);
    }

    /**
     * ERR-01 (verbose error/stack-trace disclosure) and ERR-02 (parameter-count auth-bypass pattern),
     * modelled on a real pentest finding where a leaked "ArgumentCountError" revealed exactly how many
     * path segments an internal endpoint expected, and supplying them bypassed authentication entirely.
     */
    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public RunResult runErrorDisclosureCheck(String engagementId, String targetId, String probeId, String actor) {
        Target target = errorDisclosureProbes.target(engagementId, targetId);
        ErrorDisclosureProbe p = errorDisclosureProbes.probe(targetId, probeId);

        var g = checkIntrusiveGate(engagementId, targetId);
        if (g.denyReason() != null) {
            audit.record(actor, "logic.error_disclosure_check", "Target", targetId, "probe=" + p.getLabel() + " denied: " + g.denyReason());
            throw new AccessDeniedException("Not permitted: " + g.denyReason());
        }

        List<ErrorDisclosureChecks.Result> raw = errorDisclosureChecks.checkVerboseError(p.getMethod(), p.getUrl());

        List<NormalizedFinding> toRecord = raw.stream()
                .map(r -> new NormalizedFinding(verdictRuleId("errdisclosure-", r.checkId(), r.verdict()), verdictTitle(r.verdict(), r.title()),
                        r.severity(), verdictLocation(p.getLabel(), r.location()), verdictDescription(r.verdict(), r.description()),
                        verdictRemediation(r.verdict(), r.remediation()), null))
                .toList();
        long vulnerableCount = raw.stream().filter(r -> r.verdict() == ErrorDisclosureChecks.Verdict.VULNERABLE).count();

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "errdisclosure-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "errdisclosure-logic", ScanMode.ACTIVE, toRecord, actor, "logic.error_disclosure_check",
                "probe=" + p.getLabel() + " checks=" + raw.size() + " vulnerable=" + vulnerableCount);

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromErrorDisclosure).toList(), (int) vulnerableCount);
    }

    /**
     * METH-01: a single safe HTTP OPTIONS request against one URL - never a real POST/PUT/DELETE - that
     * reports whether the server declares support for a state-changing method beyond the one it was
     * observed under. OPTIONS has no side effects by spec, so this runs under the passive gate, same as
     * DNS hygiene: it reaches no authenticated application logic at all.
     */
    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public RunResult runMethodDiscoveryCheck(String engagementId, String targetId, String url, String knownMethod, String actor) {
        Target target = identityLookup.target(engagementId, targetId);
        var result = requirePassiveGate(engagementId, targetId, ScanCategory.WEB, actor,
                "logic.method_discovery", "url=" + url);

        MethodDiscoveryChecks.Result r = methodDiscoveryChecks.checkSupportedMethods(url, knownMethod);
        List<NormalizedFinding> toRecord = List.of(new NormalizedFinding(verdictRuleId("meth-", r.checkId(), r.verdict()),
                verdictTitle(r.verdict(), r.title()), r.severity(), verdictLocation("OPTIONS probe", r.location()),
                verdictDescription(r.verdict(), r.description()), verdictRemediation(r.verdict(), r.remediation()), null));
        int vulnerableCount = r.verdict() == MethodDiscoveryChecks.Verdict.VULNERABLE ? 1 : 0;

        ScanRun run = newRun(engagementId, targetId, result.authorization().getId(), target, result.addresses(),
                "method-discovery", ScanCategory.WEB, ScanMode.PASSIVE);
        finishRun(run, target, "method-discovery", ScanMode.PASSIVE, toRecord, actor, "logic.method_discovery",
                "url=" + url + " vulnerable=" + vulnerableCount);

        return new RunResult(run.getId(), List.of(CheckView.fromMethodDiscovery(r)), vulnerableCount);
    }

    /**
     * WATK-01..08: CORS, clickjacking, open redirect, forwarded-host trust, SSTI, CRLF injection, SSRF and
     * secondary-token-binding probes (see {@link WebAttackChecks} and PENTEST_COVERAGE_PLAN.md). Which of
     * the eight runs is decided entirely by the probe's own checkType; every other field it carries
     * (bodyTemplate/targetField/targetLocation/probeValue) only matters to the checkTypes that use it.
     */
    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public RunResult runWebAttackCheck(String engagementId, String targetId, String probeId, String actor) {
        Target target = webAttackProbes.target(engagementId, targetId);
        WebAttackProbe p = webAttackProbes.probe(targetId, probeId);

        var g = checkIntrusiveGate(engagementId, targetId);
        if (g.denyReason() != null) {
            audit.record(actor, "logic.web_attack_check", "Target", targetId, "probe=" + p.getLabel() + " denied: " + g.denyReason());
            throw new AccessDeniedException("Not permitted: " + g.denyReason());
        }

        WebAttackChecks.Result r = switch (p.getCheckType()) {
            case "CORS" -> webAttackChecks.checkCors(p.getHttpMethod(), p.getUrl());
            case "CLICKJACKING" -> webAttackChecks.checkClickjacking(p.getUrl());
            case "OPEN_REDIRECT" -> webAttackChecks.checkOpenRedirect(p.getUrl(), p.getTargetField(), p.getProbeValue());
            case "FORWARDED_HOST" -> webAttackChecks.checkForwardedHostTrust(p.getHttpMethod(), p.getUrl(), p.getBodyTemplate());
            case "SSTI" -> webAttackChecks.checkSsti(p.getHttpMethod(), p.getUrl(), p.getBodyTemplate(), p.getTargetField(), p.getTargetLocation());
            case "CRLF" -> webAttackChecks.checkCrlfInjection(p.getHttpMethod(), p.getUrl(), p.getBodyTemplate(), p.getTargetField(), p.getTargetLocation());
            case "SSRF" -> webAttackChecks.checkSsrf(p.getHttpMethod(), p.getUrl(), p.getBodyTemplate(), p.getTargetField(), p.getTargetLocation(), p.getProbeValue());
            case "TOKEN_BINDING" -> webAttackChecks.checkTokenBinding(p.getHttpMethod(), p.getUrl(), p.getTargetField(), p.getProbeValue());
            default -> throw new IllegalStateException("Unknown checkType: " + p.getCheckType());
        };

        NormalizedFinding toRecord = new NormalizedFinding(verdictRuleId("webattack-", r.checkId(), r.verdict()),
                verdictTitle(r.verdict(), r.title()), r.severity(), verdictLocation(p.getLabel(), r.location()),
                verdictDescription(r.verdict(), r.description()), verdictRemediation(r.verdict(), r.remediation()), null);
        int vulnerableCount = r.verdict() == WebAttackChecks.Verdict.VULNERABLE ? 1 : 0;

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "webattack-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "webattack-logic", ScanMode.ACTIVE, List.of(toRecord), actor, "logic.web_attack_check",
                "probe=" + p.getLabel() + " checkType=" + p.getCheckType() + " vulnerable=" + vulnerableCount);

        return new RunResult(run.getId(), List.of(CheckView.fromWebAttack(r)), vulnerableCount);
    }
}
