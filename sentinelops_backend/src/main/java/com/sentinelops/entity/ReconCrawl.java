package com.sentinelops.entity;

import jakarta.persistence.*;
import java.time.Instant;

/**
 * One run of the browser-based reconnaissance / API discovery engine against a single target. Unlike a
 * {@link ScanRun}, a crawl never sends an attack payload — it only navigates and observes, so it only
 * needs the basic authorization gate (plus authenticated permission when an identity is used to log in).
 */
@Entity
@Table(name = "recon_crawl")
public class ReconCrawl {
    @Id
    @Column(length = 36)
    private String id;

    @Column(name = "engagement_id", nullable = false, length = 36)
    private String engagementId;

    @Column(name = "target_id", nullable = false, length = 36)
    private String targetId;

    @Column(name = "identity_id", length = 36)
    private String identityId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private ReconStatus status = ReconStatus.QUEUED;

    @Column(name = "started_at")
    private Instant startedAt;

    @Column(name = "finished_at")
    private Instant finishedAt;

    @Column(name = "pages_discovered", nullable = false)
    private int pagesDiscovered = 0;

    @Column(name = "endpoints_discovered", nullable = false)
    private int endpointsDiscovered = 0;

    @Column(name = "error_summary", length = 1024)
    private String errorSummary;

    @Column(name = "work_dir", length = 512)
    private String workDir;

    @Column(name = "created_by", nullable = false)
    private String createdBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    protected ReconCrawl() {}

    public ReconCrawl(String id, String engagementId, String targetId, String identityId, String createdBy) {
        this.id = id;
        this.engagementId = engagementId;
        this.targetId = targetId;
        this.identityId = identityId;
        this.createdBy = createdBy;
    }

    public String getId() { return id; }
    public String getEngagementId() { return engagementId; }
    public String getTargetId() { return targetId; }
    public String getIdentityId() { return identityId; }
    public ReconStatus getStatus() { return status; }
    public void setStatus(ReconStatus v) { this.status = v; }
    public Instant getStartedAt() { return startedAt; }
    public void setStartedAt(Instant v) { this.startedAt = v; }
    public Instant getFinishedAt() { return finishedAt; }
    public void setFinishedAt(Instant v) { this.finishedAt = v; }
    public int getPagesDiscovered() { return pagesDiscovered; }
    public void setPagesDiscovered(int v) { this.pagesDiscovered = v; }
    public int getEndpointsDiscovered() { return endpointsDiscovered; }
    public void setEndpointsDiscovered(int v) { this.endpointsDiscovered = v; }
    public String getErrorSummary() { return errorSummary; }
    public void setErrorSummary(String v) { this.errorSummary = v; }
    public String getWorkDir() { return workDir; }
    public void setWorkDir(String v) { this.workDir = v; }
    public String getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
}
