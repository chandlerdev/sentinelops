package com.sentinelops.service.logic;

import com.sentinelops.entity.Target;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Finds a login endpoint on a target from nothing but its base URL, by probing a static list of common
 * login paths and field-name pairs with a harmless, never-before-used made-up credential pair - the same
 * well-known-path guessing a real attacker would try first. This never crawls or renders a page; it is a
 * plain JSON POST probe, same mechanics as {@link LoginFlowRunner}.
 *
 * <p>A 400/401/403/422 is only trusted as "this is a real login endpoint" when it is NOT the same status
 * a large number of OTHER, unrelated candidate paths also returned. Some applications (seen on a real
 * engagement) return a blanket 401 for every single unmatched {@code /api/*} route, real or not - on such
 * an app the first common-path guess looks exactly as "plausible" as the real login endpoint, and latching
 * onto it wastes the whole crack attempt on a dead URL. When that blanket-response pattern is detected, this
 * reports {@code endpointFound = false} with an explanation instead of confidently guessing wrong.</p>
 */
@Component
public class LoginEndpointDiscovery {

    record FieldPair(String usernameField, String passwordField) {}

    /** {@code bogusCredsAccepted} means a made-up credential pair got a 2xx - a critical finding on its own. */
    public record Discovery(boolean endpointFound, boolean bogusCredsAccepted, String loginUrl,
                             String usernameField, String passwordField, String detail) {
        static Discovery notFound(String detail) {
            return new Discovery(false, false, null, null, null, detail);
        }
    }

    private static final List<String> COMMON_PATHS = List.of(
            "/api/login", "/api/auth/login", "/api/v1/auth/login", "/api/v1/login", "/api/users/login",
            "/api/session", "/auth/login", "/login", "/signin", "/api/signin", "/sign_in", "/users/sign_in",
            "/api/v1/sessions", "/api/token", "/oauth/token", "/wp-json/jwt-auth/v1/token",
            "/api/account/login", "/api/user/login", "/api/v2/login", "/api/v2/auth/login", "/api/authenticate",
            "/api/auth/signin", "/rest/login", "/rest/auth/login", "/api/v1/authenticate",
            // Apps with separate login flows per role/audience (e.g. customer vs staff/admin) namespace
            // login under a segment like this rather than a single shared endpoint.
            "/api/v1/auth/customer/login", "/api/v1/auth/staff/login", "/api/v1/auth/admin/login",
            "/api/auth/customer/login", "/api/auth/staff/login", "/api/auth/admin/login");

    private static final List<FieldPair> FIELD_PAIRS = List.of(
            new FieldPair("email", "password"), new FieldPair("username", "password"),
            new FieldPair("user", "password"), new FieldPair("login", "password"),
            new FieldPair("identifier", "password"));

    private static final int MAX_PROBES = 160;

    /** A status needs to show up for at least this many DISTINCT candidate paths before it is treated as
     *  a blanket/uniform response rather than a genuine "this specific endpoint exists" signal. */
    private static final int BLANKET_RESPONSE_PATH_THRESHOLD = 5;

    private record Candidate(String url, FieldPair fields, int status) {}

    private final LoginHttpClient http;

    public LoginEndpointDiscovery(LoginHttpClient http) {
        this.http = http;
    }

    public Discovery discover(Target target) {
        String base = target.getBaseUrl();
        if (base == null || base.isBlank()) return Discovery.notFound("Target has no base URL to probe.");

        List<Candidate> candidates = new ArrayList<>();
        Map<Integer, Set<String>> pathsByStatus = new HashMap<>();
        Set<String> candidatePathsSeen = new HashSet<>();

        int probes = 0;
        outer:
        for (String path : COMMON_PATHS) {
            String url;
            try {
                url = URI.create(base).resolve(path).toString();
            } catch (Exception ex) {
                continue;
            }
            for (FieldPair fields : FIELD_PAIRS) {
                if (probes >= MAX_PROBES) break outer;
                probes++;
                String token = UUID.randomUUID().toString().substring(0, 8);
                String body = "{\"" + fields.usernameField() + "\":\"sentinelops-probe-" + token + "@example.invalid\","
                        + "\"" + fields.passwordField() + "\":\"Zx9!Probe-" + token + "\"}";
                LoginHttpClient.Response res;
                try {
                    res = http.post(url, body);
                } catch (Exception ex) {
                    continue; // unreachable / connection error - not a login endpoint
                }
                if (res.status() == 404 || res.status() == 501) continue;
                if (res.status() >= 200 && res.status() < 300) {
                    return new Discovery(true, true, url, fields.usernameField(), fields.passwordField(),
                            "The login endpoint at " + url + " returned HTTP " + res.status()
                                    + " for a made-up, never-before-used credential pair - it accepts arbitrary credentials.");
                }
                if (res.status() == 400 || res.status() == 401 || res.status() == 403 || res.status() == 422) {
                    candidates.add(new Candidate(url, fields, res.status()));
                    if (candidatePathsSeen.add(path)) {
                        pathsByStatus.computeIfAbsent(res.status(), k -> new HashSet<>()).add(path);
                    }
                }
                // any other status (e.g. 3xx, 5xx) is inconclusive - keep trying other combinations
            }
        }

        if (candidates.isEmpty()) {
            return Discovery.notFound("No login endpoint was found after probing " + probes + " common path/field combination(s).");
        }

        Candidate first = candidates.get(0);
        int distinctPathsWithThatStatus = pathsByStatus.getOrDefault(first.status(), Set.of()).size();
        if (distinctPathsWithThatStatus >= BLANKET_RESPONSE_PATH_THRESHOLD) {
            return Discovery.notFound("Every one of " + distinctPathsWithThatStatus + " unrelated candidate paths "
                    + "(including completely made-up ones) returned the identical HTTP " + first.status()
                    + " - this application appears to return a uniform response for any unmatched API route, so a "
                    + "real login endpoint cannot be reliably distinguished from a nonexistent one this way.");
        }

        return new Discovery(true, false, first.url(), first.fields().usernameField(), first.fields().passwordField(),
                "Found a plausible login endpoint at " + first.url() + " (field names \"" + first.fields().usernameField()
                        + "\"/\"" + first.fields().passwordField() + "\"); a made-up credential pair was correctly "
                        + "refused (HTTP " + first.status() + ").");
    }
}
