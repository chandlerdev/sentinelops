package com.sentinelops.entity;

import jakarta.persistence.*;
import java.time.Instant;

/**
 * Verbose-error / stack-trace disclosure probe (ERR-01), and its parameter-count auth-bypass extension
 * (ERR-02); see PENTEST_COVERAGE_PLAN.md. No test identity is needed - the probe URL is called as
 * configured, then with mangled path segments, looking for a leaked stack trace / internal error page.
 */
@Entity
@Table(name = "error_disclosure_probe")
public class ErrorDisclosureProbe {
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

    @Column(name = "created_by", nullable = false)
    private String createdBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    protected ErrorDisclosureProbe() {}

    public ErrorDisclosureProbe(String id, String targetId, String label, String method, String url, String createdBy) {
        this.id = id;
        this.targetId = targetId;
        this.label = label;
        this.method = method;
        this.url = url;
        this.createdBy = createdBy;
    }

    public String getId() { return id; }
    public String getTargetId() { return targetId; }
    public String getLabel() { return label; }
    public String getMethod() { return method; }
    public String getUrl() { return url; }
    public String getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
}
