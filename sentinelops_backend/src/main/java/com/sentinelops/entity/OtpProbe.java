package com.sentinelops.entity;

import jakarta.persistence.*;
import java.time.Instant;

/**
 * OTP / email-verification probe (see PENTEST_COVERAGE_PLAN.md). Stores one "send OTP" request shape
 * (optional) and one "verify OTP" request shape, the latter's body carrying the literal placeholder
 * {@code {{OTP}}} where the code goes, so {@link com.sentinelops.service.logic.OtpChecks} can substitute a
 * wrong code (bypass check) or a code captured from the send-OTP response itself (reuse / expiry checks) -
 * no third-party inbox integration required.
 */
@Entity
@Table(name = "otp_probe")
public class OtpProbe {
    @Id
    @Column(length = 36)
    private String id;

    @Column(name = "target_id", nullable = false, length = 36)
    private String targetId;

    @Column(nullable = false, length = 64)
    private String label;

    @Column(name = "send_otp_url", length = 512)
    private String sendOtpUrl;

    @Column(name = "send_otp_method", length = 8)
    private String sendOtpMethod = "POST";

    @Column(name = "send_otp_body_template", columnDefinition = "TEXT")
    private String sendOtpBodyTemplate;

    @Column(name = "verify_otp_url", nullable = false, length = 512)
    private String verifyOtpUrl;

    @Column(name = "verify_otp_method", nullable = false, length = 8)
    private String verifyOtpMethod = "POST";

    /** Must contain the literal placeholder {{OTP}} at the position of the code value. */
    @Column(name = "verify_otp_body_template", nullable = false, columnDefinition = "TEXT")
    private String verifyOtpBodyTemplate;

    /** 0 = skip the expiry check. Capped (see OtpProbeService) so one run stays a bounded, synchronous call. */
    @Column(name = "expiry_wait_seconds", nullable = false)
    private int expiryWaitSeconds;

    @Column(name = "created_by", nullable = false)
    private String createdBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    protected OtpProbe() {}

    public OtpProbe(String id, String targetId, String label, String sendOtpUrl, String sendOtpMethod,
                    String sendOtpBodyTemplate, String verifyOtpUrl, String verifyOtpMethod,
                    String verifyOtpBodyTemplate, int expiryWaitSeconds, String createdBy) {
        this.id = id;
        this.targetId = targetId;
        this.label = label;
        this.sendOtpUrl = sendOtpUrl;
        this.sendOtpMethod = sendOtpMethod == null || sendOtpMethod.isBlank() ? "POST" : sendOtpMethod;
        this.sendOtpBodyTemplate = sendOtpBodyTemplate;
        this.verifyOtpUrl = verifyOtpUrl;
        this.verifyOtpMethod = verifyOtpMethod == null || verifyOtpMethod.isBlank() ? "POST" : verifyOtpMethod;
        this.verifyOtpBodyTemplate = verifyOtpBodyTemplate;
        this.expiryWaitSeconds = expiryWaitSeconds;
        this.createdBy = createdBy;
    }

    public String getId() { return id; }
    public String getTargetId() { return targetId; }
    public String getLabel() { return label; }
    public String getSendOtpUrl() { return sendOtpUrl; }
    public String getSendOtpMethod() { return sendOtpMethod; }
    public String getSendOtpBodyTemplate() { return sendOtpBodyTemplate; }
    public String getVerifyOtpUrl() { return verifyOtpUrl; }
    public String getVerifyOtpMethod() { return verifyOtpMethod; }
    public String getVerifyOtpBodyTemplate() { return verifyOtpBodyTemplate; }
    public int getExpiryWaitSeconds() { return expiryWaitSeconds; }
    public String getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
}
