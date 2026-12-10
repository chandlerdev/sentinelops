package com.sentinelops.service;

import com.sentinelops.entity.RegistrationProbe;
import com.sentinelops.entity.Target;
import com.sentinelops.entity.TargetKind;
import com.sentinelops.exception.NotFoundException;
import com.sentinelops.repository.RegistrationProbeRepository;
import com.sentinelops.util.TargetParser;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/** Registration/account-abuse probes (Category B; see PENTEST_COVERAGE_PLAN.md). */
@Service
public class RegistrationProbeService {

    private static final Pattern LABEL = Pattern.compile("^[A-Za-z0-9 ._-]{1,64}$");
    private static final Set<String> METHODS = Set.of("POST", "PUT");

    public record View(String id, String targetId, String label, String registerUrl, String method,
                       String bodyTemplate, String createdBy, Instant createdAt) {
        static View from(RegistrationProbe p) {
            return new View(p.getId(), p.getTargetId(), p.getLabel(), p.getRegisterUrl(), p.getMethod(),
                    p.getBodyTemplate(), p.getCreatedBy(), p.getCreatedAt());
        }
    }

    private final RegistrationProbeRepository probes;
    private final TestIdentityService identities;
    private final AuditService audit;

    public RegistrationProbeService(RegistrationProbeRepository probes, TestIdentityService identities, AuditService audit) {
        this.probes = probes;
        this.identities = identities;
        this.audit = audit;
    }

    Target target(String engagementId, String targetId) {
        return identities.target(engagementId, targetId);
    }

    RegistrationProbe probe(String targetId, String probeId) {
        RegistrationProbe p = probes.findById(probeId).orElseThrow(() -> new NotFoundException("Registration probe not found"));
        if (!p.getTargetId().equals(targetId)) throw new NotFoundException("Registration probe not found");
        return p;
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public View create(String engagementId, String targetId, String label, String registerUrl, String method,
                       String bodyTemplate, String actor) {
        Target t = target(engagementId, targetId);
        if (t.getKind() == TargetKind.CIDR) throw new IllegalArgumentException("A range cannot hold a registration probe.");

        if (label == null || !LABEL.matcher(label).matches()) {
            throw new IllegalArgumentException("Label must be 1-64 letters, digits, spaces, '.', '_' or '-'.");
        }
        if (registerUrl == null || registerUrl.isBlank()) throw new IllegalArgumentException("Registration URL is required.");
        String url = registerUrl.trim();
        String host;
        try {
            host = TargetParser.hostOfUrl(url);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Registration URL: " + ex.getMessage());
        }
        if (!host.equals(t.getValue())) {
            throw new IllegalArgumentException("The registration URL must be on the target's own host.");
        }
        String m = method == null || method.isBlank() ? "POST" : method.trim().toUpperCase();
        if (!METHODS.contains(m)) throw new IllegalArgumentException("Method must be one of " + METHODS + ".");
        if (bodyTemplate == null || !bodyTemplate.contains("{{email}}")) {
            throw new IllegalArgumentException("Body template must contain the placeholder \"{{email}}\" exactly once.");
        }

        RegistrationProbe p = new RegistrationProbe(UUID.randomUUID().toString(), targetId, label.trim(), url, m,
                bodyTemplate.trim(), actor);
        probes.save(p);
        audit.record(actor, "registration_probe.created", "Target", targetId, "label=" + p.getLabel() + " url=" + url);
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
        RegistrationProbe p = probe(targetId, probeId);
        probes.delete(p);
        audit.record(actor, "registration_probe.deleted", "Target", targetId, "label=" + p.getLabel());
    }
}
