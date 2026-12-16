package com.sentinelops.service.logic;

import com.sentinelops.entity.SessionType;
import com.sentinelops.entity.Severity;
import com.sentinelops.entity.TestIdentity;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * Phase 1 of the logic-testing engine (see PENTEST_COVERAGE_PLAN.md): AUTH-11 (JWT manipulation) and
 * AUTH-12 (logout does not end the session). Every check reports one of three verdicts — it never calls
 * something VULNERABLE from a single unusual response, only from evidence that the "before" state worked
 * and the "after"/tampered state should not have.
 */
@Component
public class AuthSessionChecks {

    public enum Verdict { VULNERABLE, NOT_VULNERABLE, NEEDS_MANUAL_REVIEW }

    public record Result(String checkId, String title, Verdict verdict, Severity severity, String location,
                         String description, String remediation) {
        static Result review(String checkId, String title, String why) {
            return new Result(checkId, title, Verdict.NEEDS_MANUAL_REVIEW, Severity.INFORMATIONAL, null, why, null);
        }
        static Result clean(String checkId, String title, String location) {
            return new Result(checkId, title, Verdict.NOT_VULNERABLE, Severity.INFORMATIONAL, location, null, null);
        }
    }

    private final LoginFlowRunner login;
    private final ProbeHttpClient probe;

    public AuthSessionChecks(LoginFlowRunner login, ProbeHttpClient probe) {
        this.login = login;
        this.probe = probe;
    }

    private String headerName(TestIdentity i) { return i.getSessionType() == SessionType.COOKIE ? "Cookie" : "Authorization"; }

    private String headerValue(TestIdentity i, String sessionValue) {
        if (i.getSessionType() == SessionType.COOKIE) {
            int semi = sessionValue.indexOf(';');
            return semi > 0 ? sessionValue.substring(0, semi) : sessionValue; // "name=value" only
        }
        return "Bearer " + sessionValue;
    }

    private boolean ok(int status) { return status >= 200 && status < 300; }

    private static final int LOCKOUT_PROBE_ATTEMPTS = 8;

    /** Package-private: also reused by {@link CredentialCrackService} to stop a zero-credential crack early. */
    static boolean looksLocked(int status, String detail) {
        if (status == 429) return true;
        String d = detail == null ? "" : detail.toLowerCase(java.util.Locale.ROOT);
        return d.contains("lock") || d.contains("too many") || d.contains("rate limit") || d.contains("try again later");
    }

    /**
     * AUTH-02: does the login endpoint lock or rate-limit after repeated wrong passwords? Sends a small,
     * bounded number of deliberately wrong passwords, then immediately retries the identity's REAL password.
     * Bounded at {@link #LOCKOUT_PROBE_ATTEMPTS} so this never risks locking the test identity out for long,
     * and the real password is always tried right after the loop (or as soon as a lockout signal appears).
     */
    public Result checkLockout(TestIdentity identity, String realPassword) {
        final String id = "AUTH-02";
        final String title = "No account lockout / rate-limit after repeated failed logins";
        if (identity.getLoginUrl() == null || identity.getLoginUrl().isBlank()) {
            return Result.review(id, title, "No login URL is configured for this identity.");
        }

        for (int i = 0; i < LOCKOUT_PROBE_ATTEMPTS; i++) {
            var wrong = login.attempt(identity, "Wr0ng-Probe-" + i + "-" + System.nanoTime());
            if (looksLocked(wrong.httpStatus(), wrong.detail())) {
                var real = login.attempt(identity, realPassword);
                if (real.success() && real.sessionCaptured()) {
                    return Result.review(id, title, "A wrong-password attempt (#" + (i + 1) + ") returned a "
                            + "lockout/rate-limit-looking response (" + wrong.httpStatus() + " \"" + brief(wrong.detail())
                            + "\"), but the correct password logged in right after anyway. Inconsistent behaviour; review manually.");
                }
                return new Result(id, title, Verdict.NOT_VULNERABLE, Severity.INFORMATIONAL, identity.getLoginUrl(),
                        "After " + (i + 1) + " wrong-password attempt(s), the login endpoint started refusing even "
                                + "the correct password (evidence: " + wrong.httpStatus() + " \"" + brief(wrong.detail())
                                + "\"). A lockout/rate-limit control appears to be in place. The test identity may be "
                                + "temporarily locked - wait before reusing it.", null);
            }
        }

        var real = login.attempt(identity, realPassword);
        if (real.success() && real.sessionCaptured()) {
            return new Result(id, title, Verdict.VULNERABLE, Severity.MEDIUM, identity.getLoginUrl(),
                    "Sent " + LOCKOUT_PROBE_ATTEMPTS + " wrong-password login attempts in a row, then the correct "
                            + "password, and it logged in without any delay, CAPTCHA or lockout. This endpoint has no "
                            + "visible brute-force protection, so an attacker with enough time can keep guessing "
                            + "passwords without being slowed down or blocked. (Only " + LOCKOUT_PROBE_ATTEMPTS
                            + " attempts were sent in this probe; a higher threshold further out was not tested.)",
                    "Lock or rate-limit the account (or the source IP) after a small number of consecutive failed "
                            + "login attempts, add a CAPTCHA/backoff, and log/alert on repeated failures.");
        }
        return Result.review(id, title, "After " + LOCKOUT_PROBE_ATTEMPTS + " wrong-password attempts, the correct "
                + "password also failed (status " + real.httpStatus() + " \"" + brief(real.detail())
                + "\") without a clear lockout signal. Could be a real lockout, a transient issue, or a credential "
                + "problem; review manually before reusing this identity.");
    }

    private static String brief(String s) {
        if (s == null) return "";
        return s.length() <= 200 ? s : s.substring(0, 197) + "...";
    }

    /** Small, curated spot-check list of common weak passwords - not an exhaustive breach-list dump.
     *  Package-private: also reused by {@link CredentialCrackService} for zero-credential cracking. */
    static final List<String> COMMON_WEAK_PASSWORDS = List.of(
            "password", "Password1", "Password1!", "Password123", "password123", "123456", "12345678", "123456789",
            "1234567890", "qwerty123", "qwerty1234", "letmein1", "letmein123", "admin123", "Admin123!", "welcome1",
            "Welcome1", "Welcome@123", "welcome123", "changeme", "changeme123", "test1234", "Test1234!", "test123",
            "iloveyou1", "monkey123", "dragon123", "football1", "baseball1", "trustno1", "abc123456", "abcd1234",
            "P@ssw0rd", "P@ssw0rd1", "Passw0rd!", "root1234", "toor1234", "default1", "guest1234", "demo1234",
            "company123", "Company@123", "summer2024", "summer2025", "winter2024", "winter2025", "spring2024",
            "autumn2024", "january2025", "support123", "service123", "temp1234", "temppass1", "newuser1",
            "user1234", "Qwerty@123", "Welcome2024", "Welcome2025", "Passw0rd2024", "Passw0rd2025", "123123123",
            "1q2w3e4r", "zaq12wsx", "qazwsx123", "asdf1234", "asdfgh123", "michael1", "shadow123", "master123",
            "login1234", "access123", "secure123", "secret123", "mypassword1", "changeit1", "startup123");

    /**
     * AUTH-03: can the account be logged into with a common weak password, without the tester ever supplying
     * the real credential? Only ever targets this identity's OWN configured username - never any other
     * account. Stops immediately at the first lockout/rate-limit signal (reusing {@link #looksLocked}) so
     * this never grinds through the whole list past a protection control that has already kicked in.
     */
    public Result checkWeakPassword(TestIdentity identity) {
        final String id = "AUTH-03";
        final String title = "Login accepts a common weak password";
        if (identity.getLoginUrl() == null || identity.getLoginUrl().isBlank()) {
            return Result.review(id, title, "No login URL is configured for this identity.");
        }

        int attempts = 0;
        for (String candidate : COMMON_WEAK_PASSWORDS) {
            attempts++;
            var outcome = login.attempt(identity, candidate);
            if (outcome.success() && outcome.sessionCaptured()) {
                return new Result(id, title, Verdict.VULNERABLE, Severity.HIGH, identity.getLoginUrl(),
                        "This account logged in successfully using a password from a standard list of common weak "
                                + "passwords (checked " + attempts + " candidate(s); the literal password is not recorded "
                                + "here). An attacker with no prior knowledge of this account's credentials could guess "
                                + "their way in using nothing more than a short list of commonly-used passwords.",
                        "Enforce a password strength/complexity policy, reject passwords that appear on known "
                                + "common/breached-password lists, and rate-limit or lock the account after repeated "
                                + "failed logins.");
            }
            if (looksLocked(outcome.httpStatus(), outcome.detail())) {
                return Result.review(id, title, "Stopped after " + attempts + " weak-password guess(es): the login "
                        + "endpoint returned a lockout/rate-limit-looking response (" + outcome.httpStatus() + " \""
                        + brief(outcome.detail()) + "\"). A lockout/rate-limit control appears to be in place; the "
                        + "remaining candidates were not tried so the test identity is not locked out for longer than "
                        + "necessary. The test identity may be temporarily locked - wait before reusing it.");
            }
        }
        return Result.clean(id, title, identity.getLoginUrl());
    }

    /** AUTH-12: does the session still work after logout? */
    public Result checkLogoutSessionReuse(TestIdentity identity, String password) {
        final String id = "AUTH-12";
        final String title = "Session usable after logout";
        if (identity.getProbeUrl() == null || identity.getProbeUrl().isBlank()) {
            return Result.review(id, title, "No probe endpoint is configured for this identity; cannot tell whether the session is still authenticated.");
        }
        if (identity.getLogoutUrl() == null || identity.getLogoutUrl().isBlank()) {
            return Result.review(id, title, "No logout endpoint is configured for this identity.");
        }
        var loginOutcome = login.attempt(identity, password);
        if (!loginOutcome.success() || !loginOutcome.sessionCaptured()) {
            return Result.review(id, title, "Login did not succeed or no session was captured: " + loginOutcome.detail());
        }
        String hName = headerName(identity), hVal = headerValue(identity, loginOutcome.sessionValue());

        int before;
        try {
            before = probe.call("GET", identity.getProbeUrl(), hName, hVal);
        } catch (Exception ex) {
            return Result.review(id, title, "The probe request before logout could not be sent: " + ex.getClass().getSimpleName());
        }
        if (!ok(before)) {
            return Result.review(id, title, "The session did not look authenticated before logout (probe returned " + before
                    + "). The probe endpoint or field names may be misconfigured.");
        }

        try {
            probe.call(identity.getLogoutMethod(), identity.getLogoutUrl(), hName, hVal);
        } catch (Exception ex) {
            return Result.review(id, title, "The logout request could not be sent: " + ex.getClass().getSimpleName());
        }

        int after;
        try {
            after = probe.call("GET", identity.getProbeUrl(), hName, hVal);
        } catch (Exception ex) {
            return Result.review(id, title, "The probe request after logout could not be sent: " + ex.getClass().getSimpleName());
        }
        if (ok(after)) {
            return new Result(id, title, Verdict.VULNERABLE, Severity.HIGH, identity.getProbeUrl(),
                    "The same session (" + identity.getSessionType() + ") still authenticated a request after calling "
                            + identity.getLogoutUrl() + " (probe returned " + before + " before logout and " + after + " after).",
                    "Invalidate the session (and any related token) server-side on logout, not only on the client.");
        }
        return Result.clean(id, title, identity.getProbeUrl());
    }

    /** AUTH-11: alg=none and a tampered privilege claim with the original signature left untouched. */
    public List<Result> checkJwt(TestIdentity identity, String password) {
        List<Result> out = new ArrayList<>();
        String algId = "AUTH-11a", algTitle = "JWT accepted with alg=none";
        String claimId = "AUTH-11b", claimTitle = "JWT signature not validated";

        if (identity.getSessionType() != SessionType.HEADER_BEARER) {
            out.add(Result.review(algId, algTitle, "This identity uses a cookie session, not a bearer token; JWT checks do not apply."));
            return out;
        }
        if (identity.getProbeUrl() == null || identity.getProbeUrl().isBlank()) {
            out.add(Result.review(algId, algTitle, "No probe endpoint is configured for this identity."));
            return out;
        }
        var loginOutcome = login.attempt(identity, password);
        if (!loginOutcome.success() || !loginOutcome.sessionCaptured()) {
            out.add(Result.review(algId, algTitle, "Login did not succeed or no session was captured: " + loginOutcome.detail()));
            return out;
        }
        String token = loginOutcome.sessionValue();
        if (!JwtTool.looksLikeJwt(token)) {
            out.add(Result.review(algId, algTitle, "The captured token is not a JWT (3-part, alg header); manual review needed for this session format."));
            return out;
        }

        int sane;
        try {
            sane = probe.call("GET", identity.getProbeUrl(), "Authorization", "Bearer " + token);
        } catch (Exception ex) {
            out.add(Result.review(algId, algTitle, "The sanity probe with the real token could not be sent: " + ex.getClass().getSimpleName()));
            return out;
        }
        if (!ok(sane)) {
            out.add(Result.review(algId, algTitle, "The real token did not look authenticated at the probe endpoint (" + sane + "); cannot continue."));
            return out;
        }

        // alg=none
        try {
            String forged = JwtTool.toAlgNone(token);
            int status = probe.call("GET", identity.getProbeUrl(), "Authorization", "Bearer " + forged);
            out.add(ok(status)
                    ? new Result(algId, algTitle, Verdict.VULNERABLE, Severity.CRITICAL, identity.getProbeUrl(),
                        "A token rewritten with \"alg\":\"none\" and no signature was accepted (probe returned " + status + ").",
                        "Reject tokens whose algorithm is \"none\" and verify the signature with a server-held key on every request.")
                    : Result.clean(algId, algTitle, identity.getProbeUrl()));
        } catch (Exception ex) {
            out.add(Result.review(algId, algTitle, "The alg=none probe could not be sent: " + ex.getClass().getSimpleName()));
        }

        // claim tamper, original signature left as-is
        var tampered = JwtTool.tamperPrivilegeClaim(token);
        if (tampered == null) {
            out.add(Result.review(claimId, claimTitle, "No recognisable privilege claim (role/isAdmin/scope/...) was found to tamper."));
        } else {
            try {
                int status = probe.call("GET", identity.getProbeUrl(), "Authorization", "Bearer " + tampered.token());
                out.add(ok(status)
                        ? new Result(claimId, claimTitle, Verdict.VULNERABLE, Severity.CRITICAL, identity.getProbeUrl(),
                            "The \"" + tampered.claimChanged() + "\" claim was changed without re-signing the token, and it was still "
                                    + "accepted (probe returned " + status + "). The server is not validating the JWT signature.",
                            "Verify the JWT signature on every request before trusting any claim in it.")
                        : Result.clean(claimId, claimTitle, identity.getProbeUrl()));
            } catch (Exception ex) {
                out.add(Result.review(claimId, claimTitle, "The tampered-claim probe could not be sent: " + ex.getClass().getSimpleName()));
            }
        }
        return out;
    }

    private static final java.util.regex.Pattern SENSITIVE_FIELD = java.util.regex.Pattern.compile(
            "(?i)\"(password|passwordhash|pwd|pass|secret|apikey|api_key|apisecret|clientsecret|privatekey"
                    + "|ssn|socialsecurity|creditcard|cardnumber|cvv|isadmin|is_admin|admin|internalnotes"
                    + "|role|permissions|salt)\"\\s*:\\s*(\"[^\"]*\"|\\d+|true|false)");

    /** AUTH-13: does the login response hand back data it has no business returning (password/secrets/PII/
     *  internal admin fields)? Only the FIELD NAMES found are reported — never the values, so the finding
     *  itself never carries the leaked secret. */
    public Result checkResponseLeak(TestIdentity identity, String password) {
        final String id = "AUTH-13";
        final String title = "Sensitive data exposed in login response";
        var outcome = login.attempt(identity, password);
        if (!outcome.success()) {
            return Result.review(id, title, "Login did not succeed: " + outcome.detail());
        }
        String body = outcome.rawBody();
        if (body == null || body.isBlank()) {
            return Result.review(id, title, "Login succeeded but the response body was not available to inspect "
                    + "(e.g. a cookie session with no JSON body).");
        }
        var matcher = SENSITIVE_FIELD.matcher(body);
        java.util.LinkedHashSet<String> found = new java.util.LinkedHashSet<>();
        while (matcher.find()) found.add(matcher.group(1));
        if (found.isEmpty()) {
            return Result.clean(id, title, identity.getLoginUrl());
        }
        return new Result(id, title, Verdict.VULNERABLE, Severity.HIGH, identity.getLoginUrl(),
                "The login response for " + identity.getLabel() + " includes field(s) that look sensitive: "
                        + found + ". Returning a password/secret, internal admin flags or PII in a login response "
                        + "risks exposing them to anyone who can read that response (browser history, logs, proxies, "
                        + "client-side JS, a shared/compromised device).",
                "Remove password/secret/internal-only fields from the login response. Return only what the client "
                        + "genuinely needs (e.g. an opaque session token and a minimal profile), never credentials, "
                        + "role/permission internals or other users' data.");
    }
}
