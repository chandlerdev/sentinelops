package com.sentinelops.service.logic;

import org.springframework.stereotype.Component;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Finds a well-known admin path on a target from nothing but its own origin, by sending a plain GET to a
 * static list of common admin paths - the same well-known-path guessing {@link LoginEndpointDiscovery} does
 * for login endpoints, but read-only (GET only, never POST/PUT/DELETE, so a route's own business logic is
 * never exercised). No test identity is needed or used.
 *
 * <p>Before trusting any status code, it first GETs a deliberately bogus, never-real path on the same
 * origin as a baseline. A single-page app that serves the same shell/index page for every unknown path
 * (a very common deployment) would otherwise make every single candidate path look like a 200 "hit" even
 * though nothing distinct actually exists there. A candidate whose status and body both match that baseline
 * is treated the same as a 404 and not reported.
 */
@Component
public class AdminPathProbe {

    public record Finding(String path, String url, int status, String note) {}

    private static final List<String> COMMON_ADMIN_PATHS = List.of(
            "/admin", "/admin/", "/admin/login", "/admin/dashboard", "/administrator", "/administrator/login",
            "/wp-admin", "/wp-admin/", "/wp-login.php", "/cpanel", "/phpmyadmin", "/pma",
            "/manage", "/management", "/console", "/control-panel", "/api/admin", "/api/v1/admin", "/api/v2/admin",
            "/backend", "/backoffice", "/staff", "/internal", "/cms", "/cms/admin", "/cms/login",
            "/django-admin", "/rails/admin", "/dashboard", "/admin.php", "/admin/index.php",
            "/moderator", "/superadmin");

    private final AdminPathHttpClient http;

    public AdminPathProbe(AdminPathHttpClient http) {
        this.http = http;
    }

    public List<Finding> probe(String origin) {
        List<Finding> found = new ArrayList<>();
        if (origin == null || origin.isBlank()) return found;

        AdminPathHttpClient.Response baseline = baseline(origin);

        for (String path : COMMON_ADMIN_PATHS) {
            String url;
            try {
                url = URI.create(origin).resolve(path).toString();
            } catch (Exception ex) {
                continue;
            }
            AdminPathHttpClient.Response res;
            try {
                res = http.get(url);
            } catch (Exception ex) {
                continue; // unreachable / connection error - not evidence either way
            }
            if (res.status() == 404 || res.status() == 501) continue;
            if (isSameAsBaseline(res, baseline)) continue; // generic catch-all response, not a distinct page

            found.add(new Finding(path, url, res.status(), describe(res)));
        }
        return found;
    }

    private AdminPathHttpClient.Response baseline(String origin) {
        try {
            String token = UUID.randomUUID().toString().substring(0, 8);
            String url = URI.create(origin).resolve("/sentinelops-probe-nonexistent-" + token).toString();
            return http.get(url);
        } catch (Exception ex) {
            return null; // no baseline available - still probe, just without the catch-all suppression
        }
    }

    private boolean isSameAsBaseline(AdminPathHttpClient.Response res, AdminPathHttpClient.Response baseline) {
        if (baseline == null) return false;
        if (res.status() != baseline.status()) return false;
        if (res.status() < 200 || res.status() >= 400) return false; // only suppress the common "everything is 2xx/3xx" case
        String a = res.body(), b = baseline.body();
        return a != null && a.equals(b);
    }

    private static String describe(AdminPathHttpClient.Response res) {
        if (res.status() >= 200 && res.status() < 300) {
            return "Returned HTTP " + res.status() + " directly, with no sign-in required to see it.";
        }
        if (res.status() == 401 || res.status() == 403) {
            return "Exists and is protected (HTTP " + res.status() + ").";
        }
        if (res.status() >= 300 && res.status() < 400) {
            return "Redirects (HTTP " + res.status() + (res.location() != null ? " to " + res.location() : "")
                    + "), most likely to a login page.";
        }
        return "Returned HTTP " + res.status() + ".";
    }
}
