package com.sentinelops.service.logic;

import com.sentinelops.entity.Target;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.util.List;
import java.util.UUID;

/**
 * Finds a login endpoint on a target from nothing but its base URL, by probing a static list of common
 * login paths and field-name pairs with a harmless, never-before-used made-up credential pair - the same
 * well-known-path guessing a real attacker would try first. This never crawls or renders a page; it is a
 * plain JSON POST probe, same mechanics as {@link LoginFlowRunner}.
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
            "/api/auth/signin", "/rest/login", "/rest/auth/login", "/api/v1/authenticate");

    private static final List<FieldPair> FIELD_PAIRS = List.of(
            new FieldPair("email", "password"), new FieldPair("username", "password"),
            new FieldPair("user", "password"), new FieldPair("login", "password"),
            new FieldPair("identifier", "password"));

    private static final int MAX_PROBES = 120;

    private final LoginHttpClient http;

    public LoginEndpointDiscovery(LoginHttpClient http) {
        this.http = http;
    }

    public Discovery discover(Target target) {
        String base = target.getBaseUrl();
        if (base == null || base.isBlank()) return Discovery.notFound("Target has no base URL to probe.");

        int probes = 0;
        for (String path : COMMON_PATHS) {
            String url;
            try {
                url = URI.create(base).resolve(path).toString();
            } catch (Exception ex) {
                continue;
            }
            for (FieldPair fields : FIELD_PAIRS) {
                if (probes >= MAX_PROBES) {
                    return Discovery.notFound("No login endpoint was found after probing " + probes
                            + " common path/field combination(s).");
                }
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
                    return new Discovery(true, false, url, fields.usernameField(), fields.passwordField(),
                            "Found a plausible login endpoint at " + url + " (field names \"" + fields.usernameField()
                                    + "\"/\"" + fields.passwordField() + "\"); a made-up credential pair was correctly "
                                    + "refused (HTTP " + res.status() + ").");
                }
                // any other status (e.g. 3xx, 5xx) is inconclusive - keep trying other combinations
            }
        }
        return Discovery.notFound("No login endpoint was found after probing " + probes + " common path/field combination(s).");
    }
}
