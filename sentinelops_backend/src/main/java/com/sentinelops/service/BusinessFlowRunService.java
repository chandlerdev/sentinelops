package com.sentinelops.service;

import com.sentinelops.entity.BusinessFlowRecipe;
import com.sentinelops.entity.BusinessFlowRun;
import com.sentinelops.entity.ReconStatus;
import com.sentinelops.entity.ScanCategory;
import com.sentinelops.entity.Target;
import com.sentinelops.entity.TestIdentity;
import com.sentinelops.exception.NotFoundException;
import com.sentinelops.repository.BusinessFlowRunRepository;
import com.sentinelops.service.logic.FlowStepValidator;
import com.sentinelops.service.scanner.LiveFrameReader;
import com.sentinelops.util.UrlTemplates;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

/**
 * Starts and tracks runs of a {@link BusinessFlowRecipe}, and wires the auto cross-check into the
 * EXISTING IDOR probe module once two different identities have each produced an order id for the same
 * recipe. A guided flow places a real (sandboxed) order, so it is gated exactly like the other
 * state-changing logic-test probes (see {@link LogicTestService}'s intrusive gate) — never just the
 * plain WEB gate a read-only recon crawl uses.
 */
@Service
public class BusinessFlowRunService {

    /** Hard cap: no more than this many runs of a given recipe within a rolling 24 hours. */
    private static final int MAX_RUNS_PER_RECIPE_PER_DAY = 5;

    public record View(String id, String recipeId, String targetId, String identityId, ReconStatus status,
                       int totalSteps, int currentStepIndex, String currentStepDescription,
                       String extractedOrderId, String orderDetailUrl, String errorSummary,
                       Instant startedAt, Instant finishedAt, String createdBy, Instant createdAt) {
        static View from(BusinessFlowRun r) {
            return new View(r.getId(), r.getRecipeId(), r.getTargetId(), r.getIdentityId(), r.getStatus(),
                    r.getTotalSteps(), r.getCurrentStepIndex(), r.getCurrentStepDescription(),
                    r.getExtractedOrderId(), r.getOrderDetailUrl(), r.getErrorSummary(),
                    r.getStartedAt(), r.getFinishedAt(), r.getCreatedBy(), r.getCreatedAt());
        }
    }

    public record CrossCheckResult(String probeId, LogicTestService.RunResult runResult) {}

    /** Denies with a reason, or carries the gate's allowed result through to the caller. Same shape as
     *  LogicTestService's own private Gate record — this module is just as intrusive, so it is gated the
     *  same way, copied rather than shared across unrelated services. */
    private record Gate(AuthorizationGateService.GateResult result, String denyReason) {}

    private final BusinessFlowRunRepository runs;
    private final BusinessFlowRecipeService recipes;
    private final TestIdentityService identityLookup;
    private final AuthorizationGateService gate;
    private final SettingsService settings;
    private final FlowStepValidator stepValidator;
    private final IdorProbeService idorProbes;
    private final LogicTestService logicTests;
    private final AccessService access;
    private final AuditService audit;

    public BusinessFlowRunService(BusinessFlowRunRepository runs, BusinessFlowRecipeService recipes,
                                  TestIdentityService identityLookup, AuthorizationGateService gate,
                                  SettingsService settings, FlowStepValidator stepValidator,
                                  IdorProbeService idorProbes, LogicTestService logicTests, AccessService access,
                                  AuditService audit) {
        this.runs = runs;
        this.recipes = recipes;
        this.identityLookup = identityLookup;
        this.gate = gate;
        this.settings = settings;
        this.stepValidator = stepValidator;
        this.idorProbes = idorProbes;
        this.logicTests = logicTests;
        this.access = access;
        this.audit = audit;
    }

    /** Same shape as LogicTestService.checkIntrusiveGate: a guided flow places a real order (even if
     *  sandboxed), so it needs ACTIVE + authenticated permission and the global active-scanning switch. */
    private Gate checkIntrusiveGate(String engagementId, String targetId) {
        var result = gate.evaluate(engagementId, targetId, ScanCategory.WEB, Instant.now());
        if (!result.allowed()) return new Gate(result, result.reason());
        if (!result.authorization().isAllowAuthenticated()) {
            return new Gate(result, "the signed authorization does not allow authenticated testing.");
        }
        if (!result.authorization().isAllowActive()) {
            return new Gate(result, "the signed authorization does not allow ACTIVE testing.");
        }
        if (!settings.isActiveScanningEnabled()) {
            return new Gate(result, "active scanning is switched off (Settings).");
        }
        return new Gate(result, null);
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public View start(String engagementId, String targetId, String recipeId, String identityId, String actor) {
        identityLookup.target(engagementId, targetId);
        BusinessFlowRecipe recipe = recipes.recipe(targetId, recipeId);
        TestIdentity identity = identityLookup.identity(targetId, identityId);

        var g = checkIntrusiveGate(engagementId, targetId);
        if (g.denyReason() != null) {
            audit.record(actor, "business_flow.run_started", "Target", targetId,
                    "recipe=" + recipe.getLabel() + " denied: " + g.denyReason());
            throw new AccessDeniedException("Not permitted: " + g.denyReason());
        }

        Instant cutoff = Instant.now().minus(24, ChronoUnit.HOURS);
        long recent = runs.countByRecipeIdAndCreatedAtAfter(recipeId, cutoff);
        if (recent >= MAX_RUNS_PER_RECIPE_PER_DAY) {
            throw new IllegalArgumentException("This recipe has already run " + recent
                    + " time(s) in the last 24 hours (limit " + MAX_RUNS_PER_RECIPE_PER_DAY + "). Try again later.");
        }

        int totalSteps;
        try {
            totalSteps = stepValidator.parseAndValidate(recipe.getStepsJson()).size();
        } catch (Exception ex) {
            totalSteps = 0;
        }

        BusinessFlowRun r = new BusinessFlowRun(UUID.randomUUID().toString(), engagementId, targetId, recipeId,
                identity.getId(), totalSteps, actor);
        runs.save(r);
        audit.record(actor, "business_flow.run_started", "Target", targetId,
                "recipe=" + recipe.getLabel() + " identity=" + identity.getLabel() + " run=" + r.getId());
        return View.from(r);
    }

    @Transactional(readOnly = true)
    public List<View> list(String engagementId, String targetId, String recipeId) {
        identityLookup.target(engagementId, targetId);
        recipes.recipe(targetId, recipeId);
        return runs.findByRecipeIdOrderByCreatedAtDesc(recipeId).stream().map(View::from).toList();
    }

    /** Flat lookup by run id only (the frontend polls a run's own status), scoped via its engagement -
     *  same shape as ReconCrawlService.get/crawl. */
    @Transactional(readOnly = true)
    public View get(String runId) {
        BusinessFlowRun r = runs.findById(runId).orElseThrow(() -> new NotFoundException("Business flow run not found"));
        access.requireEngagement(r.getEngagementId());
        return View.from(r);
    }

    /**
     * Serves the run's current "watch it live" frame straight from its own work dir (see
     * {@link LiveFrameReader}) - the frame is never stored in the database, only ever overwritten on disk
     * by the recon-runner container. Returns {@code null} (caller should respond 204) if the run isn't
     * RUNNING, or no frame has landed yet. Same flat-by-id, engagement-scoped lookup shape as {@link #get}.
     */
    @Transactional(readOnly = true)
    public byte[] liveFrame(String runId) {
        BusinessFlowRun r = runs.findById(runId).orElseThrow(() -> new NotFoundException("Business flow run not found"));
        access.requireEngagement(r.getEngagementId());
        if (r.getStatus() != ReconStatus.RUNNING) return null;
        return LiveFrameReader.readLatestFrame(r.getWorkDir());
    }

    /**
     * Once a recipe has been run for two different identities and both produced an extracted order id,
     * automatically builds an IDOR probe (identity A/B = the two runs' identities, resource id A/B = each
     * run's own extracted order id, url template built from the captured order-detail endpoint) via the
     * EXISTING {@link IdorProbeService#create}, then immediately runs it through the existing
     * {@link LogicTestService#runIdorCheck} execution path — never reimplementing IDOR logic.
     */
    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public CrossCheckResult crossCheckIdor(String engagementId, String targetId, String recipeId, String actor) {
        identityLookup.target(engagementId, targetId);
        BusinessFlowRecipe recipe = recipes.recipe(targetId, recipeId);

        List<BusinessFlowRun> succeeded = runs.findByRecipeIdAndStatusOrderByCreatedAtDesc(recipeId, ReconStatus.SUCCEEDED);
        BusinessFlowRun runA = null, runB = null;
        for (BusinessFlowRun r : succeeded) {
            if (r.getExtractedOrderId() == null || r.getOrderDetailUrl() == null) continue;
            if (runA == null) {
                runA = r;
            } else if (!r.getIdentityId().equals(runA.getIdentityId())) {
                runB = r;
                break;
            }
        }
        if (runA == null || runB == null) {
            throw new IllegalArgumentException("Need two successful runs of this recipe, with two different test "
                    + "identities, each of which captured an order id, before a cross-check can be built.");
        }

        String template = UrlTemplates.buildIdTemplate(runA.getOrderDetailUrl(), runA.getExtractedOrderId());
        if (template == null) {
            throw new IllegalArgumentException("Could not safely build a URL template with exactly one \"{id}\" "
                    + "placeholder from " + runA.getOrderDetailUrl() + "; create the IDOR probe manually instead.");
        }

        String label = "Guided-flow-" + recipe.getLabel();
        if (label.length() > 64) label = label.substring(0, 64);

        var probe = idorProbes.create(engagementId, targetId, label, template, "GET", null,
                runA.getIdentityId(), runA.getExtractedOrderId(), runB.getIdentityId(), runB.getExtractedOrderId(), actor);
        audit.record(actor, "business_flow.cross_check_idor", "Target", targetId,
                "recipe=" + recipe.getLabel() + " probe=" + probe.id());

        var result = logicTests.runIdorCheck(engagementId, targetId, probe.id(), actor);
        return new CrossCheckResult(probe.id(), result);
    }
}
