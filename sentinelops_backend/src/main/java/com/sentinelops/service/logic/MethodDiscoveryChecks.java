package com.sentinelops.service.logic;

import com.sentinelops.entity.Severity;
import org.springframework.stereotype.Component;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;

/**
 * METH-01: discovers which HTTP methods a URL declares support for WITHOUT ever sending one of them. The
 * OPTIONS method is defined by the HTTP spec as safe/metadata-only, so a spec-following server never runs
 * the endpoint's own business logic for it - nothing is created, changed or deleted by this check.
 * <p>
 * This exists because "the URL is hard to find" is never a real control: anything referenced by the
 * site's own shipped client-side JavaScript - or simply probed this way - is always discoverable. So
 * finding that a URL first seen via GET also declares POST/PUT/DELETE/PATCH is a prompt for a tester to
 * manually verify authorization on those methods (with the IDOR / no-session auth-bypass / business-logic
 * probes), never a reason to tell a client to "hide" or "un-list" the endpoint - the real fix is always an
 * authorization check enforced on the server for every method a route accepts, regardless of how it was found.
 */
@Component
public class MethodDiscoveryChecks {

    public enum Verdict { VULNERABLE, NOT_VULNERABLE, NEEDS_MANUAL_REVIEW }

    public record Result(String checkId, String title, Verdict verdict, Severity severity, String location,
                         String description, String remediation) {
        static Result review(String why) {
            return new Result(CHECK_ID, TITLE, Verdict.NEEDS_MANUAL_REVIEW, Severity.INFORMATIONAL, null, why, null);
        }
    }

    private static final String CHECK_ID = "METH-01";
    private static final String TITLE = "Endpoint declares support for additional HTTP methods";
    private static final List<String> STATE_CHANGING = List.of("POST", "PUT", "DELETE", "PATCH");

    private final MethodDiscoveryHttpClient http;

    public MethodDiscoveryChecks(MethodDiscoveryHttpClient http) {
        this.http = http;
    }

    /** @param knownMethod the method this URL was actually observed under (e.g. during recon); defaults to GET. */
    public Result checkSupportedMethods(String url, String knownMethod) {
        if (url == null || url.isBlank()) {
            return Result.review("No URL is configured for this probe.");
        }

        MethodDiscoveryHttpClient.Result r;
        try {
            r = http.options(url);
        } catch (Exception ex) {
            return Result.review("The OPTIONS request to " + url + " could not be sent: "
                    + ex.getClass().getSimpleName() + ". No POST/PUT/DELETE request was sent either.");
        }

        String known = (knownMethod == null || knownMethod.isBlank() ? "GET" : knownMethod).toUpperCase(Locale.ROOT);
        if (r.allowHeader() == null || r.allowHeader().isBlank()) {
            return new Result(CHECK_ID, TITLE, Verdict.NOT_VULNERABLE, Severity.INFORMATIONAL, url,
                    "An OPTIONS request to " + url + " (HTTP " + r.status() + ") did not return an Allow header, so "
                            + "the methods it supports beyond " + known + " could not be determined this way.", null);
        }

        List<String> declared = Arrays.stream(r.allowHeader().split(","))
                .map(String::trim).map(s -> s.toUpperCase(Locale.ROOT)).filter(s -> !s.isBlank()).toList();
        List<String> extra = declared.stream()
                .filter(STATE_CHANGING::contains)
                .filter(m -> !m.equals(known))
                .distinct()
                .collect(Collectors.toList());

        if (extra.isEmpty()) {
            return new Result(CHECK_ID, TITLE, Verdict.NOT_VULNERABLE, Severity.INFORMATIONAL, url,
                    "An OPTIONS request to " + url + " reports: " + String.join(", ", declared)
                            + ". No additional state-changing method beyond " + known + " was declared.", null);
        }

        return new Result(CHECK_ID, TITLE, Verdict.NEEDS_MANUAL_REVIEW, Severity.INFORMATIONAL, url,
                "A safe OPTIONS request to " + url + " (never executes the endpoint's own logic; nothing was "
                        + "created, changed or deleted) reports it also accepts " + String.join(", ", extra)
                        + ", in addition to " + known + " observed earlier. This is a prompt for manual testing, not "
                        + "a confirmed vulnerability: use the IDOR / no-session auth-bypass / business-logic probes "
                        + "to actually exercise " + String.join("/", extra) + " on this URL (with, and without, a "
                        + "valid session) and confirm it enforces the same authorization " + known + " does.",
                "Do not rely on an endpoint being hard to find or undocumented as a control: any route referenced "
                        + "by the site's own shipped JavaScript, or probed this way, is always discoverable. Enforce "
                        + "authentication and authorization independently on every HTTP method a route accepts.");
    }
}
