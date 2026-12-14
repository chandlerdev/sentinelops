package com.sentinelops.entity;

import jakarta.persistence.*;
import java.time.Instant;

/**
 * No-session forced-browsing probe (ACC-09; see PENTEST_COVERAGE_PLAN.md). The request is sent with NO
 * auth header/cookie of any kind, to check whether an endpoint the tester believes should require login
 * is in fact reachable by a fully anonymous caller.
 */
@Entity
@Table(name = "auth_bypass_probe")
public class AuthBypassProbe {
    @Id
    @Column(length = 36)
    private String id;

    @Column(name = "target_id", nullable = false, length = 36)
    private String targetId;

    @Column(nullable = false, length = 64)
    private String label;

    @Column(nullable = false, length = 8)
    private String method = "GET";

    @Column(nullable = false, length = 512)
    private String url;

    /** JSON body for non-GET methods; null/blank for GET. */
    @Column(name = "body_template", length = 2000)
    private String bodyTemplate;

    @Column(name = "created_by", nullable = false)
    private String createdBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    protected AuthBypassProbe() {}

    public AuthBypassProbe(String id, String targetId, String label, String method, String url,
                           String bodyTemplate, String createdBy) {
        this.id = id;
        this.targetId = targetId;
        this.label = label;
        this.method = method;
        this.url = url;
        this.bodyTemplate = bodyTemplate;
        this.createdBy = createdBy;
    }

    public String getId() { return id; }
    public String getTargetId() { return targetId; }
    public String getLabel() { return label; }
    public String getMethod() { return method; }
    public String getUrl() { return url; }
    public String getBodyTemplate() { return bodyTemplate; }
    public String getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
}
