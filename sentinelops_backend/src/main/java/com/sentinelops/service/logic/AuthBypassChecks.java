package com.sentinelops.service.logic;

import com.sentinelops.entity.Severity;
import org.springframework.stereotype.Component;

/**
 * No-session forced-browsing check (ACC-09; see PENTEST_COVERAGE_PLAN.md). A real pentest finding on a
 * client's application showed an internal auth-check endpoint could be reached directly, with no session
 * or credentials at all, and still return a logged-in response. This check sends the configured
 * method/url with NO auth header/cookie of any kind, to catch exactly that class of bug.
 */
@Component
public class AuthBypassChecks {

    public enum Verdict { VULNERABLE, NOT_VULNERABLE, NEEDS_MANUAL_REVIEW }

    public record Result(String checkId, String title, Verdict verdict, Severity severity, String location,
                         String description, String remediation) {
        static Result review(String checkId, String title, String why) {
            return new Result(checkId, title, Verdict.NEEDS_MANUAL_REVIEW, Severity.INFORMATIONAL, null, why, null);
        }
    }

    /** Below this body length a 2xx response is treated as too small/ambiguous to call it a real page. */
    private static final int MIN_MEANINGFUL_BODY = 40;

    private final OtpHttpClient http;

    public AuthBypassChecks(OtpHttpClient http) {
        this.http = http;
    }

    private boolean ok(int status) { return status >= 200 && status < 300; }

    public Result checkNoSessionAccess(String method, String url, String bodyTemplate) {
        String id = "ACC-09";
        String title = "Endpoint reachable with no session or credentials at all";
        if (url == null || url.isBlank()) {
            return Result.review(id, title, "No URL is configured for this probe.");
        }
        String m = method == null || method.isBlank() ? "GET" : method.toUpperCase();

        OtpHttpClient.Result r;
        try {
            r = http.send(m, url, bodyTemplate, null, null);
        } catch (Exception ex) {
            return Result.review(id, title, "The request could not be sent: " + ex.getClass().getSimpleName());
        }

        if (!ok(r.status())) {
            return new Result(id, title, Verdict.NOT_VULNERABLE, Severity.INFORMATIONAL, url, null, null);
        }
        String body = r.body() == null ? "" : r.body();
        if (body.length() < MIN_MEANINGFUL_BODY) {
            return Result.review(id, title, "The request with no session/credentials returned " + r.status()
                    + " but a very short body (" + body.length() + " chars); cannot tell whether this is a real "
                    + "page or an empty/redirect shell. Review manually.");
        }
        return new Result(id, title, Verdict.VULNERABLE, Severity.CRITICAL, url,
                "Calling " + m + " " + url + " with NO Authorization header and NO session cookie still returned "
                        + r.status() + " with a substantial response body. An endpoint that is supposed to require "
                        + "login appears to be fully reachable by an anonymous caller.",
                "Enforce an authentication check server-side on this endpoint before it does any work, and confirm "
                        + "that check cannot be bypassed by calling the route/controller action directly with "
                        + "unexpected parameters.");
    }
}
