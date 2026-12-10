package com.sentinelops.entity;

import jakarta.persistence.*;
import java.time.Instant;

/**
 * Vertical privilege escalation probe (ACC-02, ACC-08). One lower-privileged test identity's session is
 * sent to a URL+method the tester asserts is role-restricted (e.g. an admin-only route). If the request is
 * correctly denied, the engine also tries a few other HTTP verbs on the SAME url to catch authorization
 * that is enforced on one verb but not another (HTTP method tampering).
 */
@Entity
@Table(name = "priv_esc_probe")
public class PrivEscProbe {
    @Id
    @Column(length = 36)
    private String id;

    @Column(name = "target_id", nullable = false, length = 36)
    private String targetId;

    @Column(nullable = false, length = 64)
    private String label;

    @Column(name = "identity_id", nullable = false, length = 36)
    private String identityId;

    /** The method the tester believes SHOULD be denied for this identity, e.g. "GET" or "DELETE". */
    @Column(nullable = false, length = 8)
    private String method;

    @Column(nullable = false, length = 512)
    private String url;

    /** JSON body used for non-GET methods (this one and the alternate-verb probes); null for GET/HEAD. */
    @Column(name = "body_template", length = 2000)
    private String bodyTemplate;

    @Column(name = "created_by", nullable = false)
    private String createdBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    protected PrivEscProbe() {}

    public PrivEscProbe(String id, String targetId, String label, String identityId, String method, String url,
                        String bodyTemplate, String createdBy) {
        this.id = id;
        this.targetId = targetId;
        this.label = label;
        this.identityId = identityId;
        this.method = method;
        this.url = url;
        this.bodyTemplate = bodyTemplate;
        this.createdBy = createdBy;
    }

    public String getId() { return id; }
    public String getTargetId() { return targetId; }
    public String getLabel() { return label; }
    public String getIdentityId() { return identityId; }
    public String getMethod() { return method; }
    public String getUrl() { return url; }
    public String getBodyTemplate() { return bodyTemplate; }
    public String getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
}
