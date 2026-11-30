package com.sentinelops.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelops.entity.OtpProbe;
import com.sentinelops.entity.Target;
import com.sentinelops.entity.TargetKind;
import com.sentinelops.repository.OtpProbeRepository;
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
 * OTP / email-verification probes (see PENTEST_COVERAGE_PLAN.md). Stores a "send OTP" shape (optional) and
 * a "verify OTP" shape whose body carries the literal placeholder {@code {{OTP}}}, so
 * {@link LogicTestService} can replay it with a wrong code and - when the send-OTP response itself leaks a
 * code - with that captured code, for reuse and expiry checks. No brute-forcing, no external inbox needed.
 */
@Service
public class OtpProbeService {

    private static final Pattern LABEL = Pattern.compile("^[A-Za-z0-9 ._-]{1,64}$");
    private static final Set<String> METHODS = Set.of("GET", "POST", "PUT");
    private static final ObjectMapper JSON = new ObjectMapper();
    /** One sleep, inside one HTTP request/response cycle - kept well under typical proxy/server timeouts. */
    public static final int MAX_EXPIRY_WAIT_SECONDS = 90;

    public record View(String id, String targetId, String label, String sendOtpUrl, String sendOtpMethod,
                       String sendOtpBodyTemplate, String verifyOtpUrl, String verifyOtpMethod,
                       String verifyOtpBodyTemplate, int expiryWaitSeconds, String createdBy, Instant createdAt) {
        static View from(OtpProbe p) {
            return new View(p.getId(), p.getTargetId(), p.getLabel(), p.getSendOtpUrl(), p.getSendOtpMethod(),
                    p.getSendOtpBodyTemplate(), p.getVerifyOtpUrl(), p.getVerifyOtpMethod(),
                    p.getVerifyOtpBodyTemplate(), p.getExpiryWaitSeconds(), p.getCreatedBy(), p.getCreatedAt());
        }
    }

    private final OtpProbeRepository probes;
    private final TestIdentityService identities;
    private final AuditService audit;

    public OtpProbeService(OtpProbeRepository probes, TestIdentityService identities, AuditService audit) {
        this.probes = probes;
        this.identities = identities;
        this.audit = audit;
    }

    OtpProbe probe(String targetId, String probeId) {
        OtpProbe p = probes.findById(probeId)
                .orElseThrow(() -> new com.sentinelops.exception.NotFoundException("OTP probe not found"));
        if (!p.getTargetId().equals(targetId)) throw new com.sentinelops.exception.NotFoundException("OTP probe not found");
        return p;
    }

    private void checkJsonObject(String bodyTemplate, String fieldLabel, boolean required) {
        if (bodyTemplate == null || bodyTemplate.isBlank()) {
            if (required) throw new IllegalArgumentException(fieldLabel + " is required.");
            return;
        }
        if (bodyTemplate.length() > 4000) throw new IllegalArgumentException(fieldLabel + " must be at most 4000 characters.");
        try {
            JsonNode node = JSON.readTree(bodyTemplate);
            if (!node.isObject()) throw new IllegalArgumentException("not an object");
        } catch (Exception ex) {
            throw new IllegalArgumentException(fieldLabel + " must be a valid JSON object.");
        }
    }

    private String checkHost(String url, Target t, String fieldLabel) {
        if (url == null || url.isBlank()) return null;
        String host;
        try {
            host = TargetParser.hostOfUrl(url.trim());
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException(fieldLabel + ": " + ex.getMessage());
        }
        if (!host.equals(t.getValue())) throw new IllegalArgumentException(fieldLabel + " must be on the target's own host.");
        return url.trim();
    }

    private String checkMethod(String method) {
        String m = method == null || method.isBlank() ? "POST" : method.trim().toUpperCase();
        if (!METHODS.contains(m)) throw new IllegalArgumentException("HTTP method must be GET, POST or PUT.");
        return m;
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public View create(String engagementId, String targetId, String label, String sendOtpUrl, String sendOtpMethod,
                       String sendOtpBodyTemplate, String verifyOtpUrl, String verifyOtpMethod,
                       String verifyOtpBodyTemplate, Integer expiryWaitSeconds, String actor) {
        Target t = identities.target(engagementId, targetId);
        if (t.getKind() == TargetKind.CIDR) throw new IllegalArgumentException("A range cannot hold an OTP probe.");

        if (label == null || !LABEL.matcher(label).matches()) {
            throw new IllegalArgumentException("Label must be 1-64 letters, digits, spaces, '.', '_' or '-'.");
        }

        String sendUrl = checkHost(sendOtpUrl, t, "Send-OTP URL");
        String sendMethod = checkMethod(sendOtpMethod);
        checkJsonObject(sendOtpBodyTemplate, "Send-OTP body template", false);

        if (verifyOtpUrl == null || verifyOtpUrl.isBlank()) throw new IllegalArgumentException("Verify-OTP URL is required.");
        String verifyUrl = checkHost(verifyOtpUrl, t, "Verify-OTP URL");
        String verifyMethod = checkMethod(verifyOtpMethod);
        checkJsonObject(verifyOtpBodyTemplate, "Verify-OTP body template", true);
        if (!verifyOtpBodyTemplate.contains("{{OTP}}")) {
            throw new IllegalArgumentException("Verify-OTP body template must contain the placeholder {{OTP}} where the code goes.");
        }

        int wait = expiryWaitSeconds == null ? 0 : expiryWaitSeconds;
        if (wait < 0 || wait > MAX_EXPIRY_WAIT_SECONDS) {
            throw new IllegalArgumentException("Expiry wait must be between 0 (skip) and " + MAX_EXPIRY_WAIT_SECONDS + " seconds.");
        }

        OtpProbe p = new OtpProbe(UUID.randomUUID().toString(), targetId, label.trim(), sendUrl, sendMethod,
                sendOtpBodyTemplate == null ? null : sendOtpBodyTemplate.trim(), verifyUrl, verifyMethod,
                verifyOtpBodyTemplate.trim(), wait, actor);
        probes.save(p);
        audit.record(actor, "otp_probe.created", "Target", targetId,
                "label=" + p.getLabel() + " verifyOtpUrl=" + p.getVerifyOtpUrl());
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
        OtpProbe p = probe(targetId, probeId);
        probes.delete(p);
        audit.record(actor, "otp_probe.deleted", "Target", targetId, "label=" + p.getLabel());
    }
}
