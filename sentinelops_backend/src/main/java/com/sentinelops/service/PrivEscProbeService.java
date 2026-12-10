package com.sentinelops.service;

import com.sentinelops.entity.PrivEscProbe;
import com.sentinelops.entity.Target;
import com.sentinelops.entity.TargetKind;
import com.sentinelops.exception.NotFoundException;
import com.sentinelops.repository.PrivEscProbeRepository;
import com.sentinelops.util.TargetParser;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Vertical privilege escalation / HTTP method tampering probes (ACC-02, ACC-08; see PENTEST_COVERAGE_PLAN.md).
 */
@Service
public class PrivEscProbeService {

    private static final Pattern LABEL = Pattern.compile("^[A-Za-z0-9 ._-]{1,64}$");
    private static final Set<String> METHODS = Set.of("GET", "POST", "PUT", "PATCH", "DELETE");

    public record View(String id, String targetId, String label, String identityId, String method, String url,
                       String bodyTemplate, String createdBy, Instant createdAt) {
        static View from(PrivEscProbe p) {
            return new View(p.getId(), p.getTargetId(), p.getLabel(), p.getIdentityId(), p.getMethod(), p.getUrl(),
                    p.getBodyTemplate(), p.getCreatedBy(), p.getCreatedAt());
        }
    }

    private final PrivEscProbeRepository probes;
    private final TestIdentityService identities;
    private final AuditService audit;

    public PrivEscProbeService(PrivEscProbeRepository probes, TestIdentityService identities, AuditService audit) {
        this.probes = probes;
        this.identities = identities;
        this.audit = audit;
    }

    PrivEscProbe probe(String targetId, String probeId) {
        PrivEscProbe p = probes.findById(probeId).orElseThrow(() -> new NotFoundException("Privilege escalation probe not found"));
        if (!p.getTargetId().equals(targetId)) throw new NotFoundException("Privilege escalation probe not found");
        return p;
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public View create(String engagementId, String targetId, String label, String identityId, String method,
                       String url, String bodyTemplate, String actor) {
        Target t = identities.target(engagementId, targetId);
        if (t.getKind() == TargetKind.CIDR) throw new IllegalArgumentException("A range cannot hold a privilege-escalation probe.");

        if (label == null || !LABEL.matcher(label).matches()) {
            throw new IllegalArgumentException("Label must be 1-64 letters, digits, spaces, '.', '_' or '-'.");
        }
        if (identityId == null || identityId.isBlank()) throw new IllegalArgumentException("Pick a test identity.");
        identities.identity(targetId, identityId); // throws NotFoundException if missing/foreign
        if (method == null || !METHODS.contains(method.trim().toUpperCase())) {
            throw new IllegalArgumentException("Method must be one of " + METHODS + ".");
        }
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

        PrivEscProbe p = new PrivEscProbe(UUID.randomUUID().toString(), targetId, label.trim(), identityId,
                method.trim().toUpperCase(), u, bodyTemplate == null || bodyTemplate.isBlank() ? null : bodyTemplate.trim(), actor);
        probes.save(p);
        audit.record(actor, "priv_esc_probe.created", "Target", targetId, "label=" + p.getLabel() + " url=" + u);
        return View.from(p);
    }

    @Transactional(readOnly = true)
    public List<View> list(String engagementId, String targetId) {
        identities.target(engagementId, targetId);
        return probes.findByTargetIdOrderByCreatedAtAsc(targetId).stream().map(View::from).toList();
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public void delete(String engagementId, String targetId, String probeId, String actor) {
        identities.target(engagementId, targetId);
        PrivEscProbe p = probe(targetId, probeId);
        probes.delete(p);
        audit.record(actor, "priv_esc_probe.deleted", "Target", targetId, "label=" + p.getLabel());
    }
}
