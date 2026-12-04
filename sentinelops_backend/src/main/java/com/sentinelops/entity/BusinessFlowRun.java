package com.sentinelops.entity;

import jakarta.persistence.*;
import java.time.Instant;

/**
 * One run of a {@link BusinessFlowRecipe} for one stored test identity: logs in, replays the recipe's
 * steps, and (on success) captures the resulting order/resource id. Reuses {@link ReconStatus}
 * (QUEUED/RUNNING/SUCCEEDED/FAILED) rather than a near-identical enum of its own.
 */
@Entity
@Table(name = "business_flow_run")
public class BusinessFlowRun {
    @Id
    @Column(length = 36)
    private String id;

    @Column(name = "engagement_id", nullable = false, length = 36)
    private String engagementId;

    @Column(name = "target_id", nullable = false, length = 36)
    private String targetId;

    @Column(name = "recipe_id", nullable = false, length = 36)
    private String recipeId;

    @Column(name = "identity_id", nullable = false, length = 36)
    private String identityId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private ReconStatus status = ReconStatus.QUEUED;

    @Column(name = "total_steps", nullable = false)
    private int totalSteps;

    /** Updated every ~2s while RUNNING by BusinessFlowWorker polling the container's own progress file. */
    @Column(name = "current_step_index", nullable = false)
    private int currentStepIndex = 0;

    @Column(name = "current_step_description", length = 255)
    private String currentStepDescription;

    /** The resource id captured from the flow's final response, e.g. a placed order's id. */
    @Column(name = "extracted_order_id", length = 128)
    private String extractedOrderId;

    /** The URL of the captured response the order id was actually found in (feeds the IDOR cross-check's
     *  url template). */
    @Column(name = "order_detail_url", length = 1024)
    private String orderDetailUrl;

    @Column(name = "error_summary", length = 1024)
    private String errorSummary;

    @Column(name = "work_dir", length = 512)
    private String workDir;

    @Column(name = "started_at")
    private Instant startedAt;

    @Column(name = "finished_at")
    private Instant finishedAt;

    @Column(name = "created_by", nullable = false)
    private String createdBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    protected BusinessFlowRun() {}

    public BusinessFlowRun(String id, String engagementId, String targetId, String recipeId, String identityId,
                           int totalSteps, String createdBy) {
        this.id = id;
        this.engagementId = engagementId;
        this.targetId = targetId;
        this.recipeId = recipeId;
        this.identityId = identityId;
        this.totalSteps = totalSteps;
        this.createdBy = createdBy;
    }

    public String getId() { return id; }
    public String getEngagementId() { return engagementId; }
    public String getTargetId() { return targetId; }
    public String getRecipeId() { return recipeId; }
    public String getIdentityId() { return identityId; }
    public ReconStatus getStatus() { return status; }
    public void setStatus(ReconStatus v) { this.status = v; }
    public int getTotalSteps() { return totalSteps; }
    public void setTotalSteps(int v) { this.totalSteps = v; }
    public int getCurrentStepIndex() { return currentStepIndex; }
    public void setCurrentStepIndex(int v) { this.currentStepIndex = v; }
    public String getCurrentStepDescription() { return currentStepDescription; }
    public void setCurrentStepDescription(String v) { this.currentStepDescription = v; }
    public String getExtractedOrderId() { return extractedOrderId; }
    public void setExtractedOrderId(String v) { this.extractedOrderId = v; }
    public String getOrderDetailUrl() { return orderDetailUrl; }
    public void setOrderDetailUrl(String v) { this.orderDetailUrl = v; }
    public String getErrorSummary() { return errorSummary; }
    public void setErrorSummary(String v) { this.errorSummary = v; }
    public String getWorkDir() { return workDir; }
    public void setWorkDir(String v) { this.workDir = v; }
    public Instant getStartedAt() { return startedAt; }
    public void setStartedAt(Instant v) { this.startedAt = v; }
    public Instant getFinishedAt() { return finishedAt; }
    public void setFinishedAt(Instant v) { this.finishedAt = v; }
    public String getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
}
