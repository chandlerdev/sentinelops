package com.sentinelops.service.logic;

import com.sentinelops.entity.Finding;
import com.sentinelops.repository.FindingRepository;
import org.springframework.stereotype.Component;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Builds a candidate username list for a zero-credential login crack: a static list of common account
 * names, plus any email-like strings already surfaced by other checks' findings for the same target (e.g.
 * registration-abuse or disclosure checks). This is the only source of "real" usernames - nothing here
 * ever learns a username by crawling or guessing beyond what another check has already surfaced.
 */
@Component
public class UsernameHarvester {

    static final List<String> COMMON_USERNAMES = List.of(
            "admin", "administrator", "root", "test", "demo", "support", "info", "webmaster", "user", "guest",
            "superadmin", "manager", "operator", "sysadmin", "qa", "dev", "api", "service", "backup", "testuser");

    private static final Pattern EMAIL = Pattern.compile("[\\w.+-]+@[\\w-]+\\.[\\w.-]+");
    private static final int MAX_HARVESTED = 15;
    private static final int MAX_TOTAL = 25;

    private final FindingRepository findings;

    public UsernameHarvester(FindingRepository findings) {
        this.findings = findings;
    }

    /** Email-like strings pulled out of this target's own findings (title/description/location), deduped. */
    public List<String> harvest(String targetId) {
        LinkedHashSet<String> found = new LinkedHashSet<>();
        for (Finding f : findings.findByTargetId(targetId)) {
            if (found.size() >= MAX_HARVESTED) break;
            String text = String.join(" ",
                    f.getTitle() == null ? "" : f.getTitle(),
                    f.getDescription() == null ? "" : f.getDescription(),
                    f.getLocation() == null ? "" : f.getLocation());
            Matcher m = EMAIL.matcher(text);
            while (m.find() && found.size() < MAX_HARVESTED) {
                found.add(m.group().toLowerCase(Locale.ROOT));
            }
        }
        return List.copyOf(found);
    }

    /** Common usernames plus anything harvested from prior findings, deduped, capped at {@link #MAX_TOTAL}. */
    public List<String> candidateUsernames(String targetId) {
        LinkedHashSet<String> all = new LinkedHashSet<>(COMMON_USERNAMES);
        all.addAll(harvest(targetId));
        return all.stream().limit(MAX_TOTAL).toList();
    }
}
