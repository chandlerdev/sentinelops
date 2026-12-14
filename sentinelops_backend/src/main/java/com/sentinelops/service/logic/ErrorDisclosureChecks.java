package com.sentinelops.service.logic;

import com.sentinelops.entity.Severity;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Verbose error / stack-trace disclosure (ERR-01) and its parameter-count auth-bypass extension (ERR-02);
 * see PENTEST_COVERAGE_PLAN.md. Modelled on a real pentest finding: a hidden internal URL, when called
 * directly, threw a PHP "ArgumentCountError" revealing the exact number of arguments its routing expected;
 * appending the missing argument to the URL then logged the attacker straight in with no credentials.
 * ERR-01 flags the leaked error itself; ERR-02 only fires when that error names a specific argument count,
 * and reports NEEDS_MANUAL_REVIEW (never VULNERABLE) since full confirmation that it grants unauthorized
 * access cannot be proven generically.
 */
@Component
public class ErrorDisclosureChecks {

    public enum Verdict { VULNERABLE, NOT_VULNERABLE, NEEDS_MANUAL_REVIEW }

    public record Result(String checkId, String title, Verdict verdict, Severity severity, String location,
                         String description, String remediation) {
        static Result clean(String checkId, String title, String location) {
            return new Result(checkId, title, Verdict.NOT_VULNERABLE, Severity.INFORMATIONAL, location, null, null);
        }
    }

    private static final Pattern STACK_TRACE = Pattern.compile("(?i)uncaught exception|fatal error|stack trace"
            + "|traceback \\(most recent call last\\)|at System\\.|\\.java:\\d+|/var/www/|on line \\d+"
            + "|argumentcounterror|nullpointerexception|microsoft\\.net|warning: ");

    private static final Pattern ARG_COUNT_PASSED = Pattern.compile("(\\d+)\\s+passed");
    private static final Pattern ARG_COUNT_EXPECTED = Pattern.compile("(?:exactly\\s+)?(\\d+)\\s+expected|expects exactly (\\d+)|missing argument (\\d+)");

    private final OtpHttpClient http;

    public ErrorDisclosureChecks(OtpHttpClient http) {
        this.http = http;
    }

    private boolean ok(int status) { return status >= 200 && status < 300; }

    private static String snippet(String body, Matcher m) {
        int start = Math.max(0, m.start() - 40);
        int end = Math.min(body.length(), m.end() + 160);
        String s = body.substring(start, end);
        return s.length() <= 200 ? s : s.substring(0, 197) + "...";
    }

    /** @return a result for ERR-01 always, plus a result for ERR-02 only when it had something to test. */
    public List<Result> checkVerboseError(String method, String url) {
        List<Result> out = new ArrayList<>();
        String errId = "ERR-01", errTitle = "Verbose error / stack trace disclosed to the client";
        String bypassId = "ERR-02", bypassTitle = "Parameter-count manipulation may bypass authentication";

        if (url == null || url.isBlank()) {
            out.add(new Result(errId, errTitle, Verdict.NEEDS_MANUAL_REVIEW, Severity.INFORMATIONAL, null,
                    "No URL is configured for this probe.", null));
            return out;
        }
        String m = method == null || method.isBlank() ? "GET" : method.toUpperCase();

        OtpHttpClient.Result baseline;
        try {
            baseline = http.send(m, url, null, null, null);
        } catch (Exception ex) {
            out.add(new Result(errId, errTitle, Verdict.NEEDS_MANUAL_REVIEW, Severity.INFORMATIONAL, null,
                    "The baseline request could not be sent: " + ex.getClass().getSimpleName(), null));
            return out;
        }

        Matcher hit = null;
        String hitBody = null;
        String hitLocation = url;
        for (var probeUrl : List.of(url, trailingSlashVariant(url), url + "/sentinelops-probe-param")) {
            String body;
            try {
                body = probeUrl.equals(url) ? baseline.body() : http.send(m, probeUrl, null, null, null).body();
            } catch (Exception ex) {
                continue;
            }
            if (body == null) continue;
            Matcher cand = STACK_TRACE.matcher(body);
            if (cand.find()) {
                hit = cand;
                hitBody = body;
                hitLocation = probeUrl;
                break;
            }
        }

        if (hit == null) {
            out.add(Result.clean(errId, errTitle, url));
            return out;
        }

        out.add(new Result(errId, errTitle, Verdict.VULNERABLE, Severity.MEDIUM, hitLocation,
                "Calling " + m + " " + hitLocation + " returned a response containing what looks like an internal "
                        + "error/stack trace: \"" + snippet(hitBody, hit) + "\". This can leak file paths, framework "
                        + "internals, or function signatures useful for further attacks.",
                "Disable verbose/debug error output in production and return a generic error page instead."));

        Integer passed = firstGroupAsInt(ARG_COUNT_PASSED.matcher(hitBody));
        Integer expected = firstGroupAsInt(ARG_COUNT_EXPECTED.matcher(hitBody));
        if (passed == null || expected == null || expected <= passed) {
            return out; // nothing testable for ERR-02; skip silently per spec
        }
        int missing = expected - passed;
        StringBuilder retryUrl = new StringBuilder(url);
        for (int i = 0; i < missing; i++) retryUrl.append("/0");

        OtpHttpClient.Result retry;
        try {
            retry = http.send(m, retryUrl.toString(), null, null, null);
        } catch (Exception ex) {
            return out;
        }
        String retryBody = retry.body() == null ? "" : retry.body();
        String baselineBody = baseline.body() == null ? "" : baseline.body();
        boolean retryLooksClean = ok(retry.status()) && !STACK_TRACE.matcher(retryBody).find();
        boolean differsFromBaseline = retryBody.length() != baselineBody.length() || !retryBody.equals(baselineBody);
        if (retryLooksClean && differsFromBaseline) {
            out.add(new Result(bypassId, bypassTitle, Verdict.NEEDS_MANUAL_REVIEW, Severity.HIGH, retryUrl.toString(),
                    "After a verbose error at " + hitLocation + " revealed an argument-count mismatch (" + passed
                            + " passed, " + expected + " expected), appending " + missing + " extra path segment(s) ("
                            + retryUrl + ") made the endpoint return a different, error-free response (status "
                            + retry.status() + "). This matches a known parameter-count authentication-bypass "
                            + "pattern seen in real pentests - manually verify whether this grants unauthorized access.",
                    "Validate request parameters server-side with explicit checks, not by relying on a runtime "
                            + "argument-count error to reject malformed calls; never let malformed input reach "
                            + "business logic."));
        }
        return out;
    }

    private static String trailingSlashVariant(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url + "/";
    }

    private static Integer firstGroupAsInt(Matcher m) {
        if (!m.find()) return null;
        for (int i = 1; i <= m.groupCount(); i++) {
            String g = m.group(i);
            if (g != null) {
                try { return Integer.parseInt(g); } catch (NumberFormatException ignored) {}
            }
        }
        return null;
    }
}
