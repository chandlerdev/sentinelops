package com.sentinelops.recon;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.List;
import java.util.Locale;

/**
 * Pure, browser-free scope logic: the crawl must never navigate (or report an endpoint) outside the
 * origins it was explicitly told about, and must never follow a redirect off that allowlist either.
 * Kept in its own class, with no Playwright dependency, specifically so it is unit-testable without a
 * real browser (none is available in CI for this module).
 */
public final class OriginAllowlist {

    private OriginAllowlist() {}

    /** scheme://host[:port], lower-cased; empty string for anything unparsable. */
    public static String originOf(String url) {
        if (url == null) return "";
        try {
            URI u = new URI(url);
            String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
            String host = u.getHost() == null ? "" : u.getHost().toLowerCase(Locale.ROOT);
            if (host.isEmpty()) return "";
            int port = u.getPort();
            return scheme + "://" + host + (port > 0 ? ":" + port : "");
        } catch (URISyntaxException | IllegalArgumentException ex) {
            return "";
        }
    }

    public static boolean isAllowedOrigin(String url, List<String> allowedOrigins) {
        String origin = originOf(url);
        if (origin.isEmpty() || allowedOrigins == null) return false;
        for (String allowed : allowedOrigins) {
            if (origin.equalsIgnoreCase(originOf(allowed))) return true;
        }
        return false;
    }

    /** Resolves a possibly-relative href against the page it was found on; null if it isn't http(s). */
    public static String resolve(String pageUrl, String href) {
        if (href == null || href.isBlank()) return null;
        String trimmed = href.trim();
        if (trimmed.startsWith("javascript:") || trimmed.startsWith("mailto:") || trimmed.startsWith("tel:")
                || trimmed.startsWith("#")) {
            return null;
        }
        try {
            URI resolved = new URI(pageUrl).resolve(trimmed).normalize();
            String scheme = resolved.getScheme();
            if (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme)) return null;
            // Drop the fragment; it never changes which server resource gets requested.
            return new URI(resolved.getScheme(), resolved.getAuthority(), resolved.getPath(),
                    resolved.getQuery(), null).toString();
        } catch (URISyntaxException ex) {
            return null;
        }
    }
}
