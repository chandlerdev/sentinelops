package com.sentinelops.service.logic;

import com.sentinelops.entity.Severity;
import com.sentinelops.entity.SessionType;
import com.sentinelops.entity.TestIdentity;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * Vertical privilege escalation (ACC-02) and HTTP method tampering (ACC-08) - see PENTEST_COVERAGE_PLAN.md.
 * A single lower-privileged test identity's session is sent, with its configured method, to a URL the
 * tester asserts is role-restricted. If that is correctly denied, a few other HTTP verbs are tried on the
 * SAME url to catch authorization enforced on one verb but not another on the same route.
 */
@Component
public class PrivEscChecks {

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

    private static final List<String> ALT_METHODS = List.of("GET", "POST", "PUT", "DELETE");

    private final LoginFlowRunner login;
    private final ProbeHttpClient probe;
    private final OtpHttpClient writeHttp;

    public PrivEscChecks(LoginFlowRunner login, ProbeHttpClient probe, OtpHttpClient writeHttp) {
        this.login = login;
        this.probe = probe;
        this.writeHttp = writeHttp;
    }

    private String headerName(TestIdentity i) { return i.getSessionType() == SessionType.COOKIE ? "Cookie" : "Authorization"; }

    private String headerValue(TestIdentity i, String sessionValue) {
        if (i.getSessionType() == SessionType.COOKIE) {
            int semi = sessionValue.indexOf(';');
            return semi > 0 ? sessionValue.substring(0, semi) : sessionValue;
        }
        return "Bearer " + sessionValue;
    }

    private boolean ok(int status) { return status >= 200 && status < 300; }

    private record Hit(int status, int bodyLength) {}

    private Hit call(String method, String url, String bodyTemplate, String hName, String hVal) throws Exception {
        if ("GET".equalsIgnoreCase(method) || "HEAD".equalsIgnoreCase(method)) {
            var r = probe.callWithBody(method.toUpperCase(), url, hName, hVal);
            return new Hit(r.status(), r.bodyLength());
        }
        var r = writeHttp.send(method.toUpperCase(), url, bodyTemplate, hName, hVal);
        return new Hit(r.status(), r.body() == null ? 0 : r.body().length());
    }

    /**
     * {@code method}/{@code url} are the ones the tester believes should be DENIED to this identity.
     * {@code bodyTemplate} is the JSON body for non-GET methods (used for this call and the alt-verb probes).
     */
    public List<Result> checkRoleGatedAccess(TestIdentity identity, String password, String method, String url, String bodyTemplate) {
        List<Result> out = new ArrayList<>();
        String accId = "ACC-02", accTitle = "Lower-privileged identity can reach a role-restricted endpoint";
        String mtId = "ACC-08", mtTitle = "Authorization enforced inconsistently across HTTP methods";

        var loginOutcome = login.attempt(identity, password);
        if (!loginOutcome.success() || !loginOutcome.sessionCaptured()) {
            String why = "Could not log in as " + identity.getLabel() + ": " + loginOutcome.detail();
            out.add(Result.review(accId, accTitle, why));
            return out;
        }
        String hName = headerName(identity), hVal = headerValue(identity, loginOutcome.sessionValue());

        Hit primary;
        try {
            primary = call(method, url, bodyTemplate, hName, hVal);
        } catch (Exception ex) {
            out.add(Result.review(accId, accTitle, "The request could not be sent: " + ex.getClass().getSimpleName()));
            return out;
        }

        if (ok(primary.status()) && primary.bodyLength() > 0) {
            out.add(new Result(accId, accTitle, Verdict.VULNERABLE, Severity.HIGH, url,
                    identity.getLabel() + "'s session was accepted at " + method.toUpperCase() + " " + url
                            + " (status " + primary.status() + "), an endpoint this role is not supposed to reach.",
                    "Enforce role/permission checks server-side on this endpoint, not just by hiding the link or "
                            + "button in the UI."));
            return out; // direct access already works; a method-tampering bypass adds nothing further
        }
        if (ok(primary.status())) {
            out.add(Result.review(accId, accTitle, "The request returned " + primary.status() + " with an empty "
                    + "body; cannot tell whether a restricted action actually ran. Review manually."));
            return out;
        }
        out.add(Result.clean(accId, accTitle, url));

        for (String alt : ALT_METHODS) {
            if (alt.equalsIgnoreCase(method)) continue;
            Hit altHit;
            try {
                altHit = call(alt, url, bodyTemplate, hName, hVal);
            } catch (Exception ex) {
                continue; // a failed alternate-method probe is not itself informative
            }
            if (ok(altHit.status()) && altHit.bodyLength() > 0) {
                out.add(new Result(mtId, mtTitle, Verdict.VULNERABLE, Severity.HIGH, url,
                        identity.getLabel() + "'s session was denied " + method.toUpperCase() + " " + url + " but "
                                + "accepted at " + alt + " " + url + " (status " + altHit.status() + "). The "
                                + "authorization check is not applied consistently across HTTP methods on this route.",
                        "Apply the same authorization check regardless of HTTP method/verb on a given route."));
                return out; // one confirmed bypass is enough evidence
            }
        }
        out.add(Result.clean(mtId, mtTitle, url));
        return out;
    }
}
