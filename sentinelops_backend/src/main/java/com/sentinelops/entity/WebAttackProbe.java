package com.sentinelops.entity;

import jakarta.persistence.*;
import java.time.Instant;

/**
 * A generalized web-attack probe (see PENTEST_COVERAGE_PLAN.md, phase 6: CORS/clickjacking/open-redirect/
 * host-header/SSTI/CRLF/SSRF/token-binding). One reusable shape for every checkType, the same approach
 * {@link BusinessLogicProbe} takes for checkout/business-logic checks: most fields only matter for some
 * checkTypes (e.g. {@code targetField}/{@code probeValue} are unused by CORS and clickjacking).
 */
@Entity
@Table(name = "web_attack_probe")
public class WebAttackProbe {
    @Id
    @Column(length = 36)
    private String id;

    @Column(name = "target_id", nullable = false, length = 36)
    private String targetId;

    @Column(nullable = false, length = 64)
    private String label;

    @Column(name = "check_type", nullable = false, length = 32)
    private String checkType;

    @Column(nullable = false, length = 512)
    private String url;

    @Column(name = "http_method", nullable = false, length = 8)
    private String httpMethod = "GET";

    @Column(name = "body_template", length = 4000)
    private String bodyTemplate;

    @Column(name = "target_field", length = 128)
    private String targetField;

    @Column(name = "target_location", length = 16)
    private String targetLocation;

    @Column(name = "probe_value", length = 1024)
    private String probeValue;

    @Column(name = "created_by", nullable = false)
    private String createdBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    protected WebAttackProbe() {}

    public WebAttackProbe(String id, String targetId, String label, String checkType, String url, String httpMethod,
                          String bodyTemplate, String targetField, String targetLocation, String probeValue,
                          String createdBy) {
        this.id = id;
        this.targetId = targetId;
        this.label = label;
        this.checkType = checkType;
        this.url = url;
        this.httpMethod = httpMethod;
        this.bodyTemplate = bodyTemplate;
        this.targetField = targetField;
        this.targetLocation = targetLocation;
        this.probeValue = probeValue;
        this.createdBy = createdBy;
    }

    public String getId() { return id; }
    public String getTargetId() { return targetId; }
    public String getLabel() { return label; }
    public String getCheckType() { return checkType; }
    public String getUrl() { return url; }
    public String getHttpMethod() { return httpMethod; }
    public String getBodyTemplate() { return bodyTemplate; }
    public String getTargetField() { return targetField; }
    public String getTargetLocation() { return targetLocation; }
    public String getProbeValue() { return probeValue; }
    public String getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
}
