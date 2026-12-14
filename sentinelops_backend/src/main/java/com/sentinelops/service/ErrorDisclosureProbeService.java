package com.sentinelops.service;

import com.sentinelops.entity.ErrorDisclosureProbe;
import com.sentinelops.entity.Target;
import com.sentinelops.entity.TargetKind;
import com.sentinelops.exception.NotFoundException;
import com.sentinelops.repository.ErrorDisclosureProbeRepository;
import com.sentinelops.util.TargetParser;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/** Verbose error / stack-trace disclosure probes (ERR-01, ERR-02; see PENTEST_COVERAGE_PLAN.md). */
@Service
public class ErrorDisclosureProbeService {

    private static final Pattern LABEL = Pattern.compile("^[A-Za-z0-9 ._-]{1,64}$");
    private static final Set<String> METHODS = Set.of("GET", "POST", "PUT", "DELETE");

    public record View(String id, String targetId, String label, String method, String url,
                       String createdBy, Instant createdAt) {
        static View from(ErrorDisclosureProbe p) {
            return new View(p.getId(), p.getTargetId(), p.getLabel(), p.getMethod(), p.getUrl(),
                    p.getCreatedBy(), p.getCreatedAt());
        }
    }

    private final ErrorDisclosureProbeRepository probes;
    private final TestIdentityService identities;
    private final AuditService audit;

    public ErrorDisclosureProbeService(ErrorDisclosureProbeRepository probes, TestIdentityService identities, AuditService audit) {
        this.probes = probes;
        this.identities = identities;
        this.audit = audit;
    }

    Target target(String engagementId, String targetId) {
        return identities.target(engagementId, targetId);
    }

    ErrorDisclosureProbe probe(String targetId, String probeId) {
        ErrorDisclosureProbe p = probes.findById(probeId).orElseThrow(() -> new NotFoundException("Error disclosure probe not found"));
        if (!p.getTargetId().equals(targetId)) throw new NotFoundException("Error disclosure probe not found");
        return p;
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public View create(String engagementId, String targetId, String label, String method, String url, String actor) {
        Target t = target(engagementId, targetId);
        if (t.getKind() == TargetKind.CIDR) throw new IllegalArgumentException("A range cannot hold an error disclosure probe.");

        if (label == null || !LABEL.matcher(label).matches()) {
            throw new IllegalArgumentException("Label must be 1-64 letters, digits, spaces, '.', '_' or '-'.");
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
        String m = method == null || method.isBlank() ? "GET" : method.trim().toUpperCase();
        if (!METHODS.contains(m)) throw new IllegalArgumentException("Method must be one of " + METHODS + ".");

        ErrorDisclosureProbe p = new ErrorDisclosureProbe(UUID.randomUUID().toString(), targetId, label.trim(), m, u, actor);
        probes.save(p);
        audit.record(actor, "error_disclosure_probe.created", "Target", targetId, "label=" + p.getLabel() + " url=" + u);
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
        ErrorDisclosureProbe p = probe(targetId, probeId);
        probes.delete(p);
        audit.record(actor, "error_disclosure_probe.deleted", "Target", targetId, "label=" + p.getLabel());
    }
}
