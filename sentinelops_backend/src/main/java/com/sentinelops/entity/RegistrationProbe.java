package com.sentinelops.entity;

import jakarta.persistence.*;
import java.time.Instant;

/**
 * Registration/account-abuse probe (Category B: REG-01 duplicate email, REG-02 response data leak,
 * REG-03 mass-assignment at signup). No test identity is needed - each run registers its own throwaway
 * account(s) against this target's own registration endpoint.
 */
@Entity
@Table(name = "registration_probe")
public class RegistrationProbe {
    @Id
    @Column(length = 36)
    private String id;

    @Column(name = "target_id", nullable = false, length = 36)
    private String targetId;

    @Column(nullable = false, length = 64)
    private String label;

    @Column(name = "register_url", nullable = false, length = 512)
    private String registerUrl;

    @Column(nullable = false, length = 8)
    private String method = "POST";

    /** JSON body for the registration call. Must contain the literal placeholder "{{email}}" exactly once. */
    @Column(name = "body_template", nullable = false, length = 2000)
    private String bodyTemplate;

    @Column(name = "created_by", nullable = false)
    private String createdBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    protected RegistrationProbe() {}

    public RegistrationProbe(String id, String targetId, String label, String registerUrl, String method,
                             String bodyTemplate, String createdBy) {
        this.id = id;
        this.targetId = targetId;
        this.label = label;
        this.registerUrl = registerUrl;
        this.method = method;
        this.bodyTemplate = bodyTemplate;
        this.createdBy = createdBy;
    }

    public String getId() { return id; }
    public String getTargetId() { return targetId; }
    public String getLabel() { return label; }
    public String getRegisterUrl() { return registerUrl; }
    public String getMethod() { return method; }
    public String getBodyTemplate() { return bodyTemplate; }
    public String getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
}
