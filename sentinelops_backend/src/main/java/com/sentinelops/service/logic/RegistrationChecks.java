package com.sentinelops.service.logic;

import com.sentinelops.entity.Severity;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Registration/account-abuse checks (Category B; see PENTEST_COVERAGE_PLAN.md): REG-01 (duplicate
 * registration with the same email), REG-02 (sensitive data exposed in the registration response) and
 * REG-03 (mass assignment - does an unexpected "role"/"isAdmin" field in the request get accepted?).
 * Every registration call here creates a REAL account on the target using a clearly-tagged throwaway
 * email, since there is no way to probe signup behaviour without actually registering; the tester should
 * expect and can clean up these accounts afterwards.
 */
@Component
public class RegistrationChecks {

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

    private static final Pattern SENSITIVE_FIELD = Pattern.compile(
            "(?i)\"(password|passwordhash|pwd|pass|secret|apikey|api_key|apisecret|clientsecret|privatekey"
                    + "|ssn|socialsecurity|creditcard|cardnumber|cvv|isadmin|is_admin|admin|internalnotes"
                    + "|role|permissions|salt)\"\\s*:\\s*(\"[^\"]*\"|\\d+|true|false)");

    private static final Pattern ELEVATED_FIELD = Pattern.compile(
            "(?i)\"(role|isadmin|is_admin|admin|permissions|scope)\"\\s*:\\s*(\"admin\"|\"administrator\"|true)");

    private final OtpHttpClient http;

    public RegistrationChecks(OtpHttpClient http) {
        this.http = http;
    }

    private boolean ok(int status) { return status >= 200 && status < 300; }

    private static String uniqueEmail() {
        return "sentinelops-probe-" + System.nanoTime() + "@example.com";
    }

    private static String injectElevatedFields(String json) {
        int lastBrace = json.lastIndexOf('}');
        if (lastBrace < 0) return json;
        String prefix = json.substring(0, lastBrace);
        String trimmed = prefix.stripTrailing();
        boolean needsComma = !trimmed.endsWith("{") && !trimmed.endsWith(",");
        return prefix + (needsComma ? "," : "") + "\"role\":\"admin\",\"isAdmin\":true" + json.substring(lastBrace);
    }

    /** {@code bodyTemplate} must contain the literal placeholder "{{email}}" exactly once. */
    public List<Result> checkAll(String registerUrl, String method, String bodyTemplate) {
        List<Result> out = new ArrayList<>();
        String dupId = "REG-01", dupTitle = "Duplicate registration with the same email is allowed";
        String leakId = "REG-02", leakTitle = "Sensitive data exposed in registration response";
        String massId = "REG-03", massTitle = "Registration accepts unexpected privilege fields (mass assignment)";

        if (registerUrl == null || registerUrl.isBlank() || bodyTemplate == null || !bodyTemplate.contains("{{email}}")) {
            String why = "Registration URL or body template (must contain the placeholder \"{{email}}\" exactly once) is not configured.";
            out.add(Result.review(dupId, dupTitle, why));
            out.add(Result.review(leakId, leakTitle, why));
            out.add(Result.review(massId, massTitle, why));
            return out;
        }
        String m = method == null || method.isBlank() ? "POST" : method.toUpperCase();
        String email = uniqueEmail();
        String body = bodyTemplate.replace("{{email}}", email);

        OtpHttpClient.Result first;
        try {
            first = http.send(m, registerUrl, body, null, null);
        } catch (Exception ex) {
            String why = "The baseline registration request could not be sent: " + ex.getClass().getSimpleName();
            out.add(Result.review(dupId, dupTitle, why));
            out.add(Result.review(leakId, leakTitle, why));
            out.add(Result.review(massId, massTitle, why));
            return out;
        }
        if (!ok(first.status())) {
            String why = "The baseline registration was refused (status " + first.status()
                    + "); cannot continue without a working baseline registration.";
            out.add(Result.review(dupId, dupTitle, why));
            out.add(Result.review(leakId, leakTitle, why));
            out.add(Result.review(massId, massTitle, why));
            return out;
        }

        out.add(checkLeak(leakId, leakTitle, registerUrl, first.body()));
        out.add(checkDuplicate(dupId, dupTitle, registerUrl, m, body));
        out.add(checkMassAssignment(massId, massTitle, registerUrl, m, bodyTemplate));
        return out;
    }

    private Result checkLeak(String id, String title, String location, String body) {
        if (body == null || body.isBlank()) return Result.clean(id, title, location);
        var matcher = SENSITIVE_FIELD.matcher(body);
        java.util.LinkedHashSet<String> found = new java.util.LinkedHashSet<>();
        while (matcher.find()) found.add(matcher.group(1));
        if (found.isEmpty()) return Result.clean(id, title, location);
        return new Result(id, title, Verdict.VULNERABLE, Severity.HIGH, location,
                "The registration response includes field(s) that look sensitive: " + found + ". Returning a "
                        + "password/secret, internal admin flags or PII in a registration response risks exposing "
                        + "them to anyone who can read that response.",
                "Remove password/secret/internal-only fields from the registration response; return only what "
                        + "the client genuinely needs.");
    }

    private Result checkDuplicate(String id, String title, String registerUrl, String method, String body) {
        OtpHttpClient.Result r;
        try {
            r = http.send(method, registerUrl, body, null, null);
        } catch (Exception ex) {
            return Result.review(id, title, "The duplicate-registration probe could not be sent: " + ex.getClass().getSimpleName());
        }
        if (ok(r.status())) {
            return new Result(id, title, Verdict.VULNERABLE, Severity.MEDIUM, registerUrl,
                    "Registering with the exact same email twice in a row was accepted both times (status "
                            + r.status() + " on the second attempt). Unlimited duplicate registrations with one "
                            + "email can be used to spam the system, exhaust resources, or create confusing duplicate accounts.",
                    "Reject registration when the email (or other unique identifier) already exists, with a "
                            + "clear \"already registered\" response.");
        }
        return Result.clean(id, title, registerUrl);
    }

    private Result checkMassAssignment(String id, String title, String registerUrl, String method, String bodyTemplate) {
        String body = injectElevatedFields(bodyTemplate.replace("{{email}}", uniqueEmail()));
        OtpHttpClient.Result r;
        try {
            r = http.send(method, registerUrl, body, null, null);
        } catch (Exception ex) {
            return Result.review(id, title, "The mass-assignment registration probe could not be sent: " + ex.getClass().getSimpleName());
        }
        if (!ok(r.status())) return Result.clean(id, title, registerUrl);
        String b = r.body() == null ? "" : r.body();
        if (ELEVATED_FIELD.matcher(b).find()) {
            return Result.review(id, title, "Adding an unexpected \"role\"/\"isAdmin\" field to the registration "
                    + "request was accepted (status " + r.status() + ") and the response reflects an elevated "
                    + "value back. This suggests the server may be assigning request fields straight onto the new "
                    + "account's privileges; confirm by logging in as this account and checking its actual access.");
        }
        return Result.clean(id, title, registerUrl);
    }
}
