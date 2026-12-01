package com.sentinelops.service.logic;

import com.sentinelops.entity.SessionType;
import com.sentinelops.entity.Severity;
import com.sentinelops.entity.TestIdentity;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * ACC-07: sequential/incremental id enumeration. ONE identity logs in; its own id is read straight out of
 * the login response at a configured dot-path (no manual resource id needed), then the engine tries ids
 * near it (own id +/- 1..range) with the SAME session to see whether another customer's data comes back.
 */
@Component
public class IdEnumChecks {

    public enum Verdict { VULNERABLE, NOT_VULNERABLE, NEEDS_MANUAL_REVIEW }

    public record Result(String checkId, String title, Verdict verdict, Severity severity, String location,
                         String description, String remediation) {
        static Result review(String why) {
            return new Result("ACC-07", TITLE, Verdict.NEEDS_MANUAL_REVIEW, Severity.INFORMATIONAL, null, why, null);
        }
    }

    private static final String TITLE = "Sequential/incremental id exposes another customer's data (IDOR)";

    private final LoginFlowRunner login;
    private final ProbeHttpClient probe;

    public IdEnumChecks(LoginFlowRunner login, ProbeHttpClient probe) {
        this.login = login;
        this.probe = probe;
    }

    private String headerName(TestIdentity i) { return i.getSessionType() == SessionType.COOKIE ? "Cookie" : "Authorization"; }

    private String headerValue(TestIdentity i, String sessionValue) {
        if (i.getSessionType() == SessionType.COOKIE) {
            int semi = sessionValue.indexOf(';');
            return semi > 0 ? sessionValue.substring(0, semi) : sessionValue;
        }
        return "Bearer " + sessionValue;
    }

    private static String urlFor(String template, String id) {
        return template.replace("{id}", id);
    }

    private boolean ok(int status) { return status >= 200 && status < 300; }

    public Result checkSequentialIds(TestIdentity identity, String password, String idPath, String urlTemplate, int range) {
        var outcome = login.attempt(identity, password);
        if (!outcome.success() || !outcome.sessionCaptured()) {
            return Result.review("Could not log in as " + identity.getLabel() + ": " + outcome.detail());
        }
        String ownIdRaw = LoginFlowRunner.extractField(outcome.rawBody(), idPath);
        if (ownIdRaw == null) {
            return Result.review("Could not find an id at \"" + idPath + "\" in " + identity.getLabel()
                    + "'s login response; check the id path.");
        }
        long ownId;
        try {
            ownId = Long.parseLong(ownIdRaw.trim());
        } catch (NumberFormatException ex) {
            return Result.review("The value at \"" + idPath + "\" (\"" + ownIdRaw + "\") is not a plain integer id; "
                    + "sequential enumeration needs a numeric id.");
        }

        String hName = headerName(identity), hVal = headerValue(identity, outcome.sessionValue());
        String ownUrl = urlFor(urlTemplate, String.valueOf(ownId));
        ProbeHttpClient.Result ownBaseline;
        try {
            ownBaseline = probe.callWithBody("GET", ownUrl, hName, hVal);
        } catch (Exception ex) {
            return Result.review("The sanity request for " + identity.getLabel() + "'s own id (" + ownId
                    + ") could not be sent: " + ex.getClass().getSimpleName());
        }
        if (!ok(ownBaseline.status())) {
            return Result.review(identity.getLabel() + " could not read their own resource (id " + ownId + ") at "
                    + ownUrl + " (status " + ownBaseline.status() + "); check the URL template or id path.");
        }

        List<Long> leaked = new ArrayList<>();
        for (int delta = 1; delta <= range; delta++) {
            for (long candidate : new long[] { ownId - delta, ownId + delta }) {
                if (candidate <= 0 || candidate == ownId) continue;
                String url = urlFor(urlTemplate, String.valueOf(candidate));
                ProbeHttpClient.Result r;
                try {
                    r = probe.callWithBody("GET", url, hName, hVal);
                } catch (Exception ex) {
                    continue; // one failed candidate request doesn't sink the whole probe
                }
                // Same guard as cross-account IDOR: a same-shaped empty 200 is not real data.
                boolean looksLikeRealContent = ownBaseline.bodyLength() == 0 || r.bodyLength() > 0;
                if (ok(r.status()) && looksLikeRealContent) leaked.add(candidate);
            }
        }

        if (leaked.isEmpty()) {
            return new Result("ACC-07", TITLE, Verdict.NOT_VULNERABLE, Severity.INFORMATIONAL, ownUrl, null, null);
        }
        return new Result("ACC-07", TITLE, Verdict.VULNERABLE, Severity.HIGH,
                urlFor(urlTemplate, leaked.get(0).toString()),
                identity.getLabel() + "'s session (own id " + ownId + ") was able to read " + leaked.size()
                        + " neighbouring id(s) it does not own: " + leaked + ". Object ids are sequential/guessable "
                        + "and the server does not check ownership before returning the object.",
                "Check that the authenticated user owns (or is otherwise entitled to) the requested object before "
                        + "returning it, and consider using non-sequential (UUID) ids for objects reachable this way.");
    }
}
