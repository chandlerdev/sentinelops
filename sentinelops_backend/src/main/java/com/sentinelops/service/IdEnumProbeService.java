package com.sentinelops.service;

import com.sentinelops.entity.IdEnumProbe;
import com.sentinelops.entity.Target;
import com.sentinelops.entity.TargetKind;
import com.sentinelops.exception.NotFoundException;
import com.sentinelops.repository.IdEnumProbeRepository;
import com.sentinelops.util.TargetParser;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Sequential/incremental id enumeration (ACC-07; see PENTEST_COVERAGE_PLAN.md). One identity's own id is
 * read out of its own login response, so no manual resource id is needed for this probe.
 */
@Service
public class IdEnumProbeService {

    private static final Pattern LABEL = Pattern.compile("^[A-Za-z0-9 ._-]{1,64}$");
    private static final Pattern ID_PATH = Pattern.compile("^[A-Za-z0-9_.]{1,255}$");

    public record View(String id, String targetId, String label, String urlTemplate, String identityId,
                       String idPath, int idRange, String createdBy, Instant createdAt) {
        static View from(IdEnumProbe p) {
            return new View(p.getId(), p.getTargetId(), p.getLabel(), p.getUrlTemplate(), p.getIdentityId(),
                    p.getIdPath(), p.getIdRange(), p.getCreatedBy(), p.getCreatedAt());
        }
    }

    private final IdEnumProbeRepository probes;
    private final TestIdentityService identities;
    private final AuditService audit;

    public IdEnumProbeService(IdEnumProbeRepository probes, TestIdentityService identities, AuditService audit) {
        this.probes = probes;
        this.identities = identities;
        this.audit = audit;
    }

    IdEnumProbe probe(String targetId, String probeId) {
        IdEnumProbe p = probes.findById(probeId).orElseThrow(() -> new NotFoundException("Id enumeration probe not found"));
        if (!p.getTargetId().equals(targetId)) throw new NotFoundException("Id enumeration probe not found");
        return p;
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public View create(String engagementId, String targetId, String label, String urlTemplate, String identityId,
                       String idPath, Integer idRange, String actor) {
        Target t = identities.target(engagementId, targetId);
        if (t.getKind() == TargetKind.CIDR) throw new IllegalArgumentException("A range cannot hold an id enumeration probe.");

        if (label == null || !LABEL.matcher(label).matches()) {
            throw new IllegalArgumentException("Label must be 1-64 letters, digits, spaces, '.', '_' or '-'.");
        }
        if (urlTemplate == null || urlTemplate.isBlank()) throw new IllegalArgumentException("URL template is required.");
        String template = urlTemplate.trim();
        if (countOccurrences(template, "{id}") != 1) {
            throw new IllegalArgumentException("The URL template must contain the placeholder \"{id}\" exactly once.");
        }
        String host;
        try {
            host = TargetParser.hostOfUrl(template.replace("{id}", "placeholder"));
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("URL template: " + ex.getMessage());
        }
        if (!host.equals(t.getValue())) {
            throw new IllegalArgumentException("The URL template must be on the target's own host.");
        }
        if (identityId == null || identityId.isBlank()) throw new IllegalArgumentException("Pick a test identity.");
        identities.identity(targetId, identityId); // throws NotFoundException if missing/foreign
        if (idPath == null || !ID_PATH.matcher(idPath.trim()).matches()) {
            throw new IllegalArgumentException("Id path must be 1-255 letters, digits, '.' or '_' (e.g. \"data.customer.id\").");
        }
        int range = idRange == null ? 2 : idRange;
        if (range < 1 || range > 10) throw new IllegalArgumentException("Range must be between 1 and 10.");

        IdEnumProbe p = new IdEnumProbe(UUID.randomUUID().toString(), targetId, label.trim(), template,
                identityId, idPath.trim(), range, actor);
        probes.save(p);
        audit.record(actor, "id_enum_probe.created", "Target", targetId, "label=" + p.getLabel() + " template=" + template);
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
        IdEnumProbe p = probe(targetId, probeId);
        probes.delete(p);
        audit.record(actor, "id_enum_probe.deleted", "Target", targetId, "label=" + p.getLabel());
    }

    private static int countOccurrences(String haystack, String needle) {
        int count = 0, idx = 0;
        while ((idx = haystack.indexOf(needle, idx)) != -1) { count++; idx += needle.length(); }
        return count;
    }
}
