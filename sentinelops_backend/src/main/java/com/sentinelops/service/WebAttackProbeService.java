package com.sentinelops.service;

import com.sentinelops.entity.Target;
import com.sentinelops.entity.TargetKind;
import com.sentinelops.entity.WebAttackProbe;
import com.sentinelops.exception.NotFoundException;
import com.sentinelops.repository.WebAttackProbeRepository;
import com.sentinelops.util.TargetParser;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/** Generalized web-attack probes: CORS/clickjacking/open-redirect/forwarded-host/SSTI/CRLF/SSRF/
 *  token-binding (WATK-01..08; see PENTEST_COVERAGE_PLAN.md). */
@Service
public class WebAttackProbeService {

    private static final Pattern LABEL = Pattern.compile("^[A-Za-z0-9 ._-]{1,64}$");
    private static final Set<String> METHODS = Set.of("GET", "POST", "PUT", "DELETE");
    private static final Set<String> CHECK_TYPES = Set.of(
            "CORS", "CLICKJACKING", "OPEN_REDIRECT", "FORWARDED_HOST", "SSTI", "CRLF", "SSRF", "TOKEN_BINDING");
    private static final Set<String> LOCATIONS = Set.of("QUERY", "BODY", "HEADER");

    public record View(String id, String targetId, String label, String checkType, String url, String httpMethod,
                       String bodyTemplate, String targetField, String targetLocation, String probeValue,
                       String createdBy, Instant createdAt) {
        static View from(WebAttackProbe p) {
            return new View(p.getId(), p.getTargetId(), p.getLabel(), p.getCheckType(), p.getUrl(), p.getHttpMethod(),
                    p.getBodyTemplate(), p.getTargetField(), p.getTargetLocation(), p.getProbeValue(),
                    p.getCreatedBy(), p.getCreatedAt());
        }
    }

    private final WebAttackProbeRepository probes;
    private final TestIdentityService identities;
    private final AuditService audit;

    public WebAttackProbeService(WebAttackProbeRepository probes, TestIdentityService identities, AuditService audit) {
        this.probes = probes;
        this.identities = identities;
        this.audit = audit;
    }

    Target target(String engagementId, String targetId) {
        return identities.target(engagementId, targetId);
    }

    WebAttackProbe probe(String targetId, String probeId) {
        WebAttackProbe p = probes.findById(probeId).orElseThrow(() -> new NotFoundException("Web attack probe not found"));
        if (!p.getTargetId().equals(targetId)) throw new NotFoundException("Web attack probe not found");
        return p;
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public View create(String engagementId, String targetId, String label, String checkType, String url,
                       String httpMethod, String bodyTemplate, String targetField, String targetLocation,
                       String probeValue, String actor) {
        Target t = target(engagementId, targetId);
        if (t.getKind() == TargetKind.CIDR) throw new IllegalArgumentException("A range cannot hold a web attack probe.");

        if (label == null || !LABEL.matcher(label).matches()) {
            throw new IllegalArgumentException("Label must be 1-64 letters, digits, spaces, '.', '_' or '-'.");
        }
        String type = checkType == null ? "" : checkType.trim().toUpperCase();
        if (!CHECK_TYPES.contains(type)) throw new IllegalArgumentException("checkType must be one of " + CHECK_TYPES + ".");

        if (url == null || url.isBlank()) throw new IllegalArgumentException("URL is required.");
        String u = url.trim();
        String host;
        try {
            host = TargetParser.hostOfUrl(u);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("URL: " + ex.getMessage());
        }
        if (!host.equals(t.getValue())) {
            throw new IllegalArgumentException("The URL must be on the target's own host.");
        }
        String m = httpMethod == null || httpMethod.isBlank() ? "GET" : httpMethod.trim().toUpperCase();
        if (!METHODS.contains(m)) throw new IllegalArgumentException("httpMethod must be one of " + METHODS + ".");

        String loc = targetLocation == null || targetLocation.isBlank() ? null : targetLocation.trim().toUpperCase();
        if (loc != null && !LOCATIONS.contains(loc)) throw new IllegalArgumentException("targetLocation must be one of " + LOCATIONS + ".");

        WebAttackProbe p = new WebAttackProbe(UUID.randomUUID().toString(), targetId, label.trim(), type, u, m,
                bodyTemplate, targetField, loc, probeValue, actor);
        probes.save(p);
        audit.record(actor, "web_attack_probe.created", "Target", targetId, "label=" + p.getLabel() + " checkType=" + type + " url=" + u);
        return View.from(p);
    }

    @Transactional(readOnly = true)
    public List<View> list(String engagementId, String targetId) {
        target(engagementId, targetId);
        return probes.findByTargetIdOrderByCreatedAtAsc(targetId).stream().map(View::from).toList();
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public void delete(String engagementId, String targetId, String probeId, String actor) {
        target(engagementId, targetId);
        WebAttackProbe p = probe(targetId, probeId);
        probes.delete(p);
        audit.record(actor, "web_attack_probe.deleted", "Target", targetId, "label=" + p.getLabel());
    }
}
