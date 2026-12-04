package com.sentinelops.service;

import com.sentinelops.entity.BusinessFlowRecipe;
import com.sentinelops.entity.Target;
import com.sentinelops.entity.TargetKind;
import com.sentinelops.exception.NotFoundException;
import com.sentinelops.repository.BusinessFlowRecipeRepository;
import com.sentinelops.service.logic.FlowStepValidator;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Guided Business Flow recipes (see PENTEST_COVERAGE_PLAN-style module): a tester-authored, ordered
 * sequence of UI steps replayed against one target's own checkout flow by {@code FlowRunnerMain}. Never
 * auto-discovered — every site's checkout UI differs — so a tester writes and edits these explicitly,
 * same CRUD pattern as every other per-target entity in this codebase (access-scoped through
 * {@link TestIdentityService#target}).
 */
@Service
public class BusinessFlowRecipeService {

    private static final Pattern LABEL = Pattern.compile("^[A-Za-z0-9 ._-]{1,64}$");
    private static final Pattern ORDER_ID_PATH = Pattern.compile("^[A-Za-z0-9_.]{1,128}$");

    public record View(String id, String targetId, String label, String stepsJson, String orderIdPath,
                       int stepCount, String createdBy, Instant createdAt) {
        static View from(BusinessFlowRecipe r, int stepCount) {
            return new View(r.getId(), r.getTargetId(), r.getLabel(), r.getStepsJson(), r.getOrderIdPath(),
                    stepCount, r.getCreatedBy(), r.getCreatedAt());
        }
    }

    private final BusinessFlowRecipeRepository recipes;
    private final TestIdentityService identityLookup;
    private final FlowStepValidator stepValidator;
    private final AuditService audit;

    public BusinessFlowRecipeService(BusinessFlowRecipeRepository recipes, TestIdentityService identityLookup,
                                     FlowStepValidator stepValidator, AuditService audit) {
        this.recipes = recipes;
        this.identityLookup = identityLookup;
        this.stepValidator = stepValidator;
        this.audit = audit;
    }

    /** Package-private: also used by {@link BusinessFlowRunService}. */
    BusinessFlowRecipe recipe(String targetId, String recipeId) {
        BusinessFlowRecipe r = recipes.findById(recipeId)
                .orElseThrow(() -> new NotFoundException("Business flow recipe not found"));
        if (!r.getTargetId().equals(targetId)) throw new NotFoundException("Business flow recipe not found");
        return r;
    }

    private String validateOrderIdPath(String orderIdPath) {
        String path = orderIdPath == null || orderIdPath.isBlank() ? "id" : orderIdPath.trim();
        if (!ORDER_ID_PATH.matcher(path).matches()) {
            throw new IllegalArgumentException("Order id path may only contain letters, digits, '.' or '_'.");
        }
        return path;
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public View create(String engagementId, String targetId, String label, String stepsJson, String orderIdPath,
                       String actor) {
        Target t = identityLookup.target(engagementId, targetId);
        if (t.getKind() == TargetKind.CIDR) {
            throw new IllegalArgumentException("A range cannot hold a business flow recipe.");
        }
        if (label == null || !LABEL.matcher(label).matches()) {
            throw new IllegalArgumentException("Label must be 1-64 letters, digits, spaces, '.', '_' or '-'.");
        }
        var steps = stepValidator.parseAndValidate(stepsJson);
        String path = validateOrderIdPath(orderIdPath);

        BusinessFlowRecipe r = new BusinessFlowRecipe(UUID.randomUUID().toString(), targetId, label.trim(),
                stepsJson.trim(), path, actor);
        recipes.save(r);
        audit.record(actor, "business_flow.recipe_created", "Target", targetId,
                "label=" + r.getLabel() + " steps=" + FlowStepValidator.redactedSummary(steps));
        return View.from(r, steps.size());
    }

    @Transactional(readOnly = true)
    public List<View> list(String engagementId, String targetId) {
        identityLookup.target(engagementId, targetId);
        return recipes.findByTargetIdOrderByCreatedAtAsc(targetId).stream()
                .map(r -> View.from(r, countSteps(r.getStepsJson())))
                .toList();
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public View update(String engagementId, String targetId, String recipeId, String label, String stepsJson,
                       String orderIdPath, String actor) {
        identityLookup.target(engagementId, targetId);
        BusinessFlowRecipe r = recipe(targetId, recipeId);
        if (label == null || !LABEL.matcher(label).matches()) {
            throw new IllegalArgumentException("Label must be 1-64 letters, digits, spaces, '.', '_' or '-'.");
        }
        var steps = stepValidator.parseAndValidate(stepsJson);
        String path = validateOrderIdPath(orderIdPath);

        r.setLabel(label.trim());
        r.setStepsJson(stepsJson.trim());
        r.setOrderIdPath(path);
        recipes.save(r);
        audit.record(actor, "business_flow.recipe_updated", "Target", targetId,
                "label=" + r.getLabel() + " steps=" + FlowStepValidator.redactedSummary(steps));
        return View.from(r, steps.size());
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public void delete(String engagementId, String targetId, String recipeId, String actor) {
        identityLookup.target(engagementId, targetId);
        BusinessFlowRecipe r = recipe(targetId, recipeId);
        recipes.delete(r);
        audit.record(actor, "business_flow.recipe_deleted", "Target", targetId, "label=" + r.getLabel());
    }

    private int countSteps(String stepsJson) {
        try {
            return stepValidator.parseAndValidate(stepsJson).size();
        } catch (Exception ex) {
            return 0; // a recipe already stored is trusted; this is only a display count
        }
    }
}
