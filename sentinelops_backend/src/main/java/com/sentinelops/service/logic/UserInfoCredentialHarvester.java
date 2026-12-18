package com.sentinelops.service.logic;

import com.sentinelops.entity.DiscoveredEndpoint;
import com.sentinelops.repository.DiscoveredEndpointRepository;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Looks for a credential leak sitting in plain sight: a GET endpoint that this target's own browser recon
 * crawl already discovered (see {@link DiscoveredEndpointRepository}), whose URL looks like it returns
 * user/profile/account data, answered WITHOUT any session or test identity at all. Some apps leave a
 * "my profile"-shaped endpoint reachable by anyone and happily hand back the record (including, sometimes,
 * a password/secret field someone never should have serialized). This never crawls anything itself and
 * never authenticates - it only re-reads a handful of URLs the recon crawl already surfaced for this
 * target, same read-only GET used by {@link AdminPathProbe}.
 *
 * <p>Two things come out of this: (1) any email-like string seen in a response - a stronger username guess
 * than a generic common-username list, because it is a real account on this target - and (2) at most ONE
 * directly-paired (email, password) tuple, for the rare but damning case where a single response contains
 * both together. The paired password is handed back in-memory only, with the exact same "never log, never
 * persist literal value outside one crack attempt" discipline {@link CredentialCrackService} already uses
 * for {@code crackedPasswordForPersistOnly} - see that class for how it is consumed.
 */
@Component
public class UserInfoCredentialHarvester {

    /** {@code pairedEmail}/{@code pairedPassword} are both non-null only when the SAME response body
     *  contained both together; otherwise both are null even if {@code emails} is non-empty. */
    public record Harvest(List<String> emails, String pairedEmail, String pairedPassword) {
        static Harvest none() {
            return new Harvest(List.of(), null, null);
        }
    }

    /** Case-insensitive substring match on the URL's PATH ONLY (never the query string, which could
     *  coincidentally contain one of these words for an unrelated endpoint). */
    private static final List<String> USER_INFO_KEYWORDS = List.of(
            "user", "profile", "account", "member", "customer");

    /** Same pattern {@link UsernameHarvester} already uses - deliberately not reinvented. */
    private static final Pattern EMAIL = Pattern.compile("[\\w.+-]+@[\\w-]+\\.[\\w.-]+");

    /** A JSON-ish "key": "value" pair whose key name looks like a password/secret field. A full JSON parse
     *  is not needed - this is a regex scan of an already 4KB-capped body, consistent with how this
     *  codebase already treats response bodies (see {@link AuthSessionChecks}). */
    private static final Pattern PASSWORD_FIELD = Pattern.compile(
            "\"(?:password|pass|pwd|secret)\"\\s*:\\s*\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);

    /** Hard cap on how many discovered endpoints are ever probed - this must never become an unbounded scan. */
    private static final int MAX_CANDIDATES = 10;
    private static final int MAX_EMAILS = 15;

    private final DiscoveredEndpointRepository endpoints;
    private final AdminPathHttpClient http;

    public UserInfoCredentialHarvester(DiscoveredEndpointRepository endpoints, AdminPathHttpClient http) {
        this.endpoints = endpoints;
        this.http = http;
    }

    public Harvest harvest(String targetId) {
        List<String> candidates = endpoints.findByTargetIdOrderByDiscoveredAtDesc(targetId).stream()
                .filter(e -> "GET".equalsIgnoreCase(e.getMethod()))
                .map(DiscoveredEndpoint::getUrl)
                .filter(UserInfoCredentialHarvester::looksLikeUserInfoPath)
                .distinct()
                .limit(MAX_CANDIDATES)
                .toList();
        if (candidates.isEmpty()) return Harvest.none();

        LinkedHashSet<String> emails = new LinkedHashSet<>();
        String pairedEmail = null;
        String pairedPassword = null;

        for (String url : candidates) {
            AdminPathHttpClient.Response res;
            try {
                res = http.get(url);
            } catch (Exception ex) {
                continue; // unreachable / connection error - never aborts the rest of the candidates
            }
            String body = res.body();
            if (body == null || body.isBlank()) continue;

            String emailInThisBody = null;
            Matcher emailMatcher = EMAIL.matcher(body);
            while (emailMatcher.find() && emails.size() < MAX_EMAILS) {
                String found = emailMatcher.group().toLowerCase(Locale.ROOT);
                emails.add(found);
                if (emailInThisBody == null) emailInThisBody = found;
            }

            if (pairedEmail == null && emailInThisBody != null) {
                Matcher pwMatcher = PASSWORD_FIELD.matcher(body);
                if (pwMatcher.find()) {
                    pairedEmail = emailInThisBody;
                    pairedPassword = pwMatcher.group(1);
                }
            }
        }

        return new Harvest(List.copyOf(emails), pairedEmail, pairedPassword);
    }

    private static boolean looksLikeUserInfoPath(String url) {
        if (url == null) return false;
        String path;
        try {
            path = URI.create(url).getPath();
        } catch (Exception ex) {
            return false;
        }
        if (path == null || path.isBlank()) return false;
        String lower = path.toLowerCase(Locale.ROOT);
        for (String keyword : USER_INFO_KEYWORDS) {
            if (lower.contains(keyword)) return true;
        }
        return false;
    }
}
