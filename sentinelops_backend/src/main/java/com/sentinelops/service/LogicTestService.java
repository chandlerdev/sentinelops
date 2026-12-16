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
import com.sentinelops.service.logic.OtpChecks;
import com.sentinelops.service.logic.PrivEscChecks;
import com.sentinelops.service.logic.RegistrationChecks;
import com.sentinelops.service.logic.UploadChecks;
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
 * a real ACTIVE scan ever runs. Only confirmed-vulnerable results become Findings; "not vulnerable" and
 * "needs manual review" are returned to the caller but never stored as a finding.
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
                            AuthorizationGateService gate, SettingsService settings, AuthSessionChecks authChecks,
                            IdorChecks idorChecks, IdEnumChecks idEnumChecks, UploadChecks uploadChecks,
                            BusinessLogicChecks businessChecks,
                            OtpChecks otpChecks, DnsHygieneChecks dnsHygieneChecks,
                            DefaultCredentialChecks defaultCredentialChecks, DependencyChecks dependencyChecks,
                            PrivEscChecks privEscChecks, RegistrationChecks registrationChecks,
                            AuthBypassChecks authBypassChecks, ErrorDisclosureChecks errorDisclosureChecks,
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
        int added = scanExecutor.ingest(run, target, tool, mode, toRecord);
        run.setFindingCount(toRecord.size());
        run.setStatus(ScanStatus.COMPLETED);
        run.setEndedAt(Instant.now());
        scanRuns.save(run);
        audit.record(actor, auditAction, "Target", target.getId(), auditDetail + " new=" + added);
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

        List<NormalizedFinding> toRecord = new ArrayList<>();
        for (var r : raw) {
            if (r.verdict() == OtpChecks.Verdict.VULNERABLE) {
                toRecord.add(new NormalizedFinding("otp-" + r.checkId().toLowerCase(), r.title(), r.severity(),
                        p.getLabel() + " @ " + r.location(), r.description(), r.remediation(), null));
            }
        }

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "otp-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "otp-logic", ScanMode.ACTIVE, toRecord, actor, "logic.otp_check",
                "probe=" + p.getLabel() + " checks=" + raw.size() + " vulnerable=" + toRecord.size());

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromOtp).toList(), toRecord.size());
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

        List<NormalizedFinding> toRecord = new ArrayList<>();
        for (var r : raw) {
            if (r.verdict() == AuthSessionChecks.Verdict.VULNERABLE) {
                toRecord.add(new NormalizedFinding("auth-" + r.checkId().toLowerCase(), r.title(), r.severity(),
                        identity.getLabel() + " @ " + r.location(), r.description(), r.remediation(), null));
            }
        }

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "auth-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "auth-logic", ScanMode.ACTIVE, toRecord, actor, "logic.auth_checks",
                "identity=" + identity.getLabel() + " checks=" + raw.size() + " vulnerable=" + toRecord.size());

        return new RunResult(run.getId(), raw.stream().map(CheckView::from).toList(), toRecord.size());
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

        var identity = identityLookup.create(engagementId, targetId, "Auto-cracked (" + java.time.LocalDate.now() + ")",
                crack.discoveredLoginUrl(), crack.usernameField(), crack.passwordField(), crack.crackedUsername(),
                crack.crackedPasswordForPersistOnly(), null, SessionType.HEADER_BEARER, null, null, null, actor);

        NormalizedFinding finding = crack.bogusCredsAccepted()
                ? new NormalizedFinding("acc-crack-bogus", "Login accepts arbitrary / made-up credentials",
                    Severity.CRITICAL, crack.discoveredLoginUrl(), crack.detail(),
                    "Reject any login attempt whose credentials do not match a real account; never return a 2xx "
                            + "response (or a session/token) for an unknown username or a wrong password.", null)
                : new NormalizedFinding("acc-crack-weak", "Login crackable with no prior knowledge (username and password both guessed)",
                    Severity.CRITICAL, crack.discoveredLoginUrl(), crack.detail(),
                    "Enforce account lockout/rate-limiting on the login endpoint, reject common/breached passwords, "
                            + "and avoid predictable default/admin-style usernames so credentials cannot be guessed "
                            + "from a short, well-known list with no prior reconnaissance.", null);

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

        List<NormalizedFinding> toRecord = new ArrayList<>();
        for (var r : raw) {
            if (r.verdict() == IdorChecks.Verdict.VULNERABLE) {
                toRecord.add(new NormalizedFinding("idor-" + r.checkId().toLowerCase(), r.title(), r.severity(),
                        p.getLabel() + " @ " + r.location(), r.description(), r.remediation(), null));
            }
        }

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "idor-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "idor-logic", ScanMode.ACTIVE, toRecord, actor, "logic.idor_check",
                "probe=" + p.getLabel() + " checks=" + raw.size() + " vulnerable=" + toRecord.size());

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromIdor).toList(), toRecord.size());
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

        List<NormalizedFinding> toRecord = new ArrayList<>();
        if (r.verdict() == IdEnumChecks.Verdict.VULNERABLE) {
            toRecord.add(new NormalizedFinding("idenum-" + r.checkId().toLowerCase(), r.title(), r.severity(),
                    p.getLabel() + " @ " + r.location(), r.description(), r.remediation(), null));
        }

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "idenum-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "idenum-logic", ScanMode.ACTIVE, toRecord, actor, "logic.id_enum_check",
                "probe=" + p.getLabel() + " checks=" + raw.size() + " vulnerable=" + toRecord.size());

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromIdEnum).toList(), toRecord.size());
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

        List<NormalizedFinding> toRecord = new ArrayList<>();
        for (var r : raw) {
            if (r.verdict() == UploadChecks.Verdict.VULNERABLE) {
                toRecord.add(new NormalizedFinding("upload-" + r.checkId().toLowerCase(), r.title(), r.severity(),
                        p.getLabel() + " @ " + r.location(), r.description(), r.remediation(), null));
            }
        }

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "upload-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "upload-logic", ScanMode.ACTIVE, toRecord, actor, "logic.upload_check",
                "probe=" + p.getLabel() + " checks=" + raw.size() + " vulnerable=" + toRecord.size());

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromUpload).toList(), toRecord.size());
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

        List<NormalizedFinding> toRecord = new ArrayList<>();
        for (var r : raw) {
            if (r.verdict() == BusinessLogicChecks.Verdict.VULNERABLE) {
                toRecord.add(new NormalizedFinding("biz-" + r.checkId().toLowerCase(), r.title(), r.severity(),
                        p.getLabel() + " @ " + r.location(), r.description(), r.remediation(), null));
            }
        }

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "biz-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "biz-logic", ScanMode.ACTIVE, toRecord, actor, "logic.business_check",
                "probe=" + p.getLabel() + " checks=" + raw.size() + " vulnerable=" + toRecord.size());

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromBusiness).toList(), toRecord.size());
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
        List<NormalizedFinding> toRecord = new ArrayList<>();
        for (var r : raw) {
            if (r.verdict() == DnsHygieneChecks.Verdict.VULNERABLE) {
                toRecord.add(new NormalizedFinding("dns-" + r.checkId().toLowerCase(), r.title(), r.severity(),
                        r.location(), r.description(), r.remediation(), null));
            }
        }

        ScanRun run = newRun(engagementId, targetId, result.authorization().getId(), target, result.addresses(),
                "dns-hygiene", ScanCategory.NETWORK, ScanMode.PASSIVE);
        finishRun(run, target, "dns-hygiene", ScanMode.PASSIVE, toRecord, actor, "logic.dns_hygiene",
                "domain=" + target.getValue() + " checks=" + raw.size() + " vulnerable=" + toRecord.size());

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromDns).toList(), toRecord.size());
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
        List<NormalizedFinding> toRecord = new ArrayList<>();
        if (r.verdict() == DefaultCredentialChecks.Verdict.VULNERABLE) {
            toRecord.add(new NormalizedFinding("net-" + r.checkId().toLowerCase(), r.title(), r.severity(),
                    shape.getLabel() + " @ " + r.location(), r.description(), r.remediation(), null));
        }

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(),
                "default-creds", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "default-creds", ScanMode.ACTIVE, toRecord, actor, "logic.default_creds",
                "identity=" + shape.getLabel() + " vulnerable=" + toRecord.size());

        return new RunResult(run.getId(), List.of(CheckView.fromDefaultCreds(r)), toRecord.size());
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

        List<NormalizedFinding> toRecord = new ArrayList<>();
        for (var r : raw) {
            if (r.verdict() == PrivEscChecks.Verdict.VULNERABLE) {
                toRecord.add(new NormalizedFinding("privesc-" + r.checkId().toLowerCase(), r.title(), r.severity(),
                        p.getLabel() + " @ " + r.location(), r.description(), r.remediation(), null));
            }
        }

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "privesc-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "privesc-logic", ScanMode.ACTIVE, toRecord, actor, "logic.priv_esc_check",
                "probe=" + p.getLabel() + " checks=" + raw.size() + " vulnerable=" + toRecord.size());

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromPrivEsc).toList(), toRecord.size());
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

        List<NormalizedFinding> toRecord = new ArrayList<>();
        for (var r : raw) {
            if (r.verdict() == RegistrationChecks.Verdict.VULNERABLE) {
                toRecord.add(new NormalizedFinding("reg-" + r.checkId().toLowerCase(), r.title(), r.severity(),
                        p.getLabel() + " @ " + r.location(), r.description(), r.remediation(), null));
            }
        }

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "registration-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "registration-logic", ScanMode.ACTIVE, toRecord, actor, "logic.registration_check",
                "probe=" + p.getLabel() + " checks=" + raw.size() + " vulnerable=" + toRecord.size());

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromRegistration).toList(), toRecord.size());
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

        List<NormalizedFinding> toRecord = new ArrayList<>();
        if (raw.verdict() == AuthBypassChecks.Verdict.VULNERABLE) {
            toRecord.add(new NormalizedFinding("authbypass-" + raw.checkId().toLowerCase(), raw.title(), raw.severity(),
                    p.getLabel() + " @ " + raw.location(), raw.description(), raw.remediation(), null));
        }

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "authbypass-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "authbypass-logic", ScanMode.ACTIVE, toRecord, actor, "logic.auth_bypass_check",
                "probe=" + p.getLabel() + " vulnerable=" + toRecord.size());

        return new RunResult(run.getId(), List.of(CheckView.fromAuthBypass(raw)), toRecord.size());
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

        List<NormalizedFinding> toRecord = new ArrayList<>();
        for (var r : raw) {
            if (r.verdict() == ErrorDisclosureChecks.Verdict.VULNERABLE) {
                toRecord.add(new NormalizedFinding("errdisclosure-" + r.checkId().toLowerCase(), r.title(), r.severity(),
                        p.getLabel() + " @ " + r.location(), r.description(), r.remediation(), null));
            }
        }

        ScanRun run = newRun(engagementId, targetId, g.result().authorization().getId(), target, g.result().addresses(), "errdisclosure-logic", ScanCategory.WEB, ScanMode.ACTIVE);
        finishRun(run, target, "errdisclosure-logic", ScanMode.ACTIVE, toRecord, actor, "logic.error_disclosure_check",
                "probe=" + p.getLabel() + " checks=" + raw.size() + " vulnerable=" + toRecord.size());

        return new RunResult(run.getId(), raw.stream().map(CheckView::fromErrorDisclosure).toList(), toRecord.size());
    }
}
