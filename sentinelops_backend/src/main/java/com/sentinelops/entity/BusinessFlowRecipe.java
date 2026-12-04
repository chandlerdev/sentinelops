package com.sentinelops.entity;

import jakarta.persistence.*;
import java.time.Instant;

/**
 * A tester-authored, ordered sequence of UI steps (click/fill/waitForURL) to replay against one target's
 * own checkout flow — never auto-discovered, since every site's checkout UI differs. See
 * {@code BusinessFlowRecipeService} for validation and {@code FlowRunnerMain} (recon-runner module) for
 * how a run actually replays it.
 */
@Entity
@Table(name = "business_flow_recipe")
public class BusinessFlowRecipe {
    @Id
    @Column(length = 36)
    private String id;

    @Column(name = "target_id", nullable = false, length = 36)
    private String targetId;

    @Column(nullable = false, length = 64)
    private String label;

    /** Ordered JSON array of steps; see BusinessFlowRecipeService / FlowStepValidator for its shape. */
    @Column(name = "steps_json", nullable = false, columnDefinition = "TEXT")
    private String stepsJson;

    /** Dot-path into the final captured response JSON where the placed order's id is found. */
    @Column(name = "order_id_path", nullable = false, length = 128)
    private String orderIdPath = "id";

    @Column(name = "created_by", nullable = false)
    private String createdBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    protected BusinessFlowRecipe() {}

    public BusinessFlowRecipe(String id, String targetId, String label, String stepsJson, String orderIdPath,
                              String createdBy) {
        this.id = id;
        this.targetId = targetId;
        this.label = label;
        this.stepsJson = stepsJson;
        this.orderIdPath = orderIdPath;
        this.createdBy = createdBy;
    }

    public String getId() { return id; }
    public String getTargetId() { return targetId; }
    public String getLabel() { return label; }
    public void setLabel(String v) { this.label = v; }
    public String getStepsJson() { return stepsJson; }
    public void setStepsJson(String v) { this.stepsJson = v; }
    public String getOrderIdPath() { return orderIdPath; }
    public void setOrderIdPath(String v) { this.orderIdPath = v; }
    public String getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
}
