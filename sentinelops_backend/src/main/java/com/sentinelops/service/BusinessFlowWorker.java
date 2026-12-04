package com.sentinelops.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sentinelops.config.AppProperties;
import com.sentinelops.entity.*;
import com.sentinelops.repository.BusinessFlowRecipeRepository;
import com.sentinelops.repository.BusinessFlowRunRepository;
import com.sentinelops.repository.ScanRunRepository;
import com.sentinelops.repository.TestIdentityRepository;
import com.sentinelops.service.logic.FlowLeakScanner;
import com.sentinelops.service.scanner.DockerRunner;
import com.sentinelops.service.scanner.NormalizedFinding;
import com.sentinelops.util.SecretBox;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Runs ONE claimed {@link BusinessFlowRun} (status RUNNING) to the end: builds the SAME Playwright-Java
 * container image the browser-recon engine uses (its jar now also runs {@code FlowRunnerMain}, picked by
 * a leading "flow" argument — see recon-runner's {@code ReconRunnerMain.main} dispatch), polls the
 * container's own progress file for live step updates WHILE the (blocking) container run is in flight,
 * then ingests the extracted order id and scans every response the flow captured for leaked secrets.
 * Gated exactly like {@link LogicTestService}'s intrusive checks: a guided flow places a real (sandboxed)
 * order, so it is never queued without ACTIVE + authenticated permission.
 */
@Component
public class BusinessFlowWorker {

    private static final Logger log = LoggerFactory.getLogger(BusinessFlowWorker.class);
    private static final ObjectMapper JSON = new ObjectMapper();

    private final BusinessFlowRunRepository runs;
    private final BusinessFlowRecipeRepository recipes;
    private final TestIdentityRepository identities;
    private final AuthorizationGateService gate;
    private final DockerRunner docker;
    private final ScanExecutor scanExecutor;
    private final ScanRunRepository scanRuns;
    private final AuditService audit;
    private final AppProperties props;
    private final TransactionTemplate tx;
    private final FlowLeakScanner leakScanner;
    private final ExecutorService pool;
    private final AtomicInteger active = new AtomicInteger();

    public BusinessFlowWorker(BusinessFlowRunRepository runs, BusinessFlowRecipeRepository recipes,
                              TestIdentityRepository identities, AuthorizationGateService gate, DockerRunner docker,
                              ScanExecutor scanExecutor, ScanRunRepository scanRuns, AuditService audit,
                              AppProperties props, TransactionTemplate tx, FlowLeakScanner leakScanner) {
        this.runs = runs;
        this.recipes = recipes;
        this.identities = identities;
        this.gate = gate;
        this.docker = docker;
        this.scanExecutor = scanExecutor;
        this.scanRuns = scanRuns;
        this.audit = audit;
        this.props = props;
        this.tx = tx;
        this.leakScanner = leakScanner;
        this.pool = Executors.newFixedThreadPool(1, r -> {
            Thread t = new Thread(r, "business-flow-worker");
            t.setDaemon(true);
            return t;
        });
    }

    @Scheduled(fixedDelayString = "${sentinelops.scan.engine.poll-ms:5000}", initialDelay = 14000)
    public void poll() {
        if (!props.getScan().getEngine().isEnabled()) return;
        if (active.get() > 0) return; // one guided flow at a time is plenty for a feature this new
        BusinessFlowRun next = runs.findFirstByStatusOrderByCreatedAtAsc(ReconStatus.QUEUED).orElse(null);
        if (next == null) return;
        if (runs.claim(next.getId(), Instant.now()) != 1) return; // someone else got it first
        active.incrementAndGet();
        String id = next.getId();
        pool.submit(() -> {
            try {
                execute(id);
            } catch (RuntimeException ex) {
                log.error("Business flow run {} crashed", id, ex);
            } finally {
                active.decrementAndGet();
            }
        });
    }

    @EventListener(ApplicationReadyEvent.class)
    public void recoverInterrupted() {
        for (BusinessFlowRun r : runs.findByStatus(ReconStatus.RUNNING)) {
            docker.kill(DockerRunner.containerName("bizflow", r.getId()));
            r.setStatus(ReconStatus.FAILED);
            r.setFinishedAt(Instant.now());
            r.setErrorSummary("Interrupted by a restart of the platform. Request the run again.");
            runs.save(r);
        }
    }

    private void execute(String runId) {
        BusinessFlowRun run = runs.findById(runId).orElse(null);
        if (run == null || run.getStatus() != ReconStatus.RUNNING) return;
        try {
            doExecute(run);
        } catch (IllegalArgumentException | IllegalStateException ex) {
            fail(run, ex.getMessage());
        } catch (IOException ex) {
            log.warn("Business flow run {} I/O problem: {}", runId, ex.getMessage());
            fail(run, "Could not run or read the flow tool: " + brief(ex.getMessage()));
        } catch (Exception ex) {
            log.error("Business flow run {} failed", runId, ex);
            fail(run, "Unexpected business-flow engine error (see server log).");
        }
    }

    private void doExecute(BusinessFlowRun run) throws IOException {
        var re = gate.evaluate(run.getEngagementId(), run.getTargetId(), ScanCategory.WEB, Instant.now());
        if (!re.allowed()) {
            fail(run, "Gate denied at execution: " + re.reason());
            return;
        }
        Target target = re.target();

        BusinessFlowRecipe recipe = recipes.findById(run.getRecipeId()).orElse(null);
        if (recipe == null || !recipe.getTargetId().equals(target.getId())) {
            fail(run, "The business flow recipe for this run no longer exists.");
            return;
        }
        TestIdentity identity = identities.findById(run.getIdentityId()).orElse(null);
        if (identity == null || !identity.getTargetId().equals(target.getId())) {
            fail(run, "The stored test identity for this run no longer exists.");
            return;
        }
        if (!re.authorization().isAllowAuthenticated() || !re.authorization().isAllowActive()) {
            fail(run, "The signed authorization no longer allows active, authenticated testing.");
            return;
        }

        String host = target.getValue();
        String baseUrl = target.getBaseUrl() != null && !target.getBaseUrl().isBlank()
                ? target.getBaseUrl().trim() : "https://" + host;
        String origin = originOf(baseUrl);

        AppProperties.Engine eng = props.getScan().getEngine();
        Path root = Path.of(eng.getWorkDir()).toAbsolutePath();
        Files.createDirectories(root);
        Path outDir = root.resolve(run.getId());
        Files.createDirectories(outDir);
        outDir.toFile().setWritable(true, false);
        outDir.toFile().setReadable(true, false);
        outDir.toFile().setExecutable(true, false);
        run.setWorkDir(outDir.toString());
        runs.save(run);

        ObjectNode config = JSON.createObjectNode();
        config.put("baseUrl", baseUrl);
        config.putArray("allowedOrigins").add(origin);
        config.put("timeoutSeconds", eng.getFlowTimeoutMinutes() * 60);
        config.put("orderIdPath", recipe.getOrderIdPath());
        ArrayNode stepsOut = config.putArray("steps");
        for (JsonNode step : JSON.readTree(recipe.getStepsJson())) stepsOut.add(step);

        String password = new SecretBox(props.getSecurity().getSecretKey()).decrypt(identity.getEncPassword());
        ObjectNode idNode = config.putObject("identity");
        idNode.put("loginUrl", identity.getLoginUrl());
        idNode.put("usernameField", identity.getUsernameField());
        idNode.put("passwordField", identity.getPasswordField());
        idNode.put("username", identity.getUsername());
        idNode.put("password", password);
        idNode.put("tokenPath", identity.getTokenPath());
        idNode.put("sessionType", identity.getSessionType().name());

        String configFile = "flow-config.json";
        List<String> pins = target.isLab() || target.getKind() != TargetKind.DOMAIN ? List.of()
                : re.addresses().stream().filter(a -> a.matches("^[0-9]{1,3}(\\.[0-9]{1,3}){3}$")).toList();

        var spec = new DockerRunner.RunSpec(
                DockerRunner.containerName("bizflow", run.getId()),
                eng.getReconImage(),
                target.isLab() ? eng.getLabNetwork() : eng.getScanNetwork(),
                host, pins, outDir, "/out",
                // Same jar/entrypoint as the recon crawl; "flow" is the dispatch argument, then the
                // flow runner's own two CLI args (config path, output dir) - never the full invocation.
                List.of("flow", "/out/" + configFile, "/out"),
                Duration.ofMinutes(eng.getFlowTimeoutMinutes()));

        audit.record("worker", "business_flow.worker_started", "Target", target.getId(),
                "run=" + run.getId() + " recipe=" + recipe.getLabel() + " identity=" + identity.getLabel());

        // Live progress: the container writes its own progress.json into the shared work dir after each
        // step; this polls it every ~2s WHILE the (blocking) docker run below is in flight, and stops as
        // soon as that call returns, success or not.
        Path progressFile = outDir.resolve("progress.json");
        ScheduledExecutorService progressPoller = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "business-flow-progress-" + run.getId());
            t.setDaemon(true);
            return t;
        });
        progressPoller.scheduleAtFixedRate(() -> pollProgress(run.getId(), progressFile), 2, 2, TimeUnit.SECONDS);

        com.sentinelops.service.scanner.CommandExecutor.Result result;
        try {
            Path cfg = outDir.resolve(configFile);
            Files.writeString(cfg, config.toString(), StandardCharsets.UTF_8);
            cfg.toFile().setReadable(true, false); // the container's unprivileged user must read it
            result = docker.run(spec);
        } finally {
            progressPoller.shutdownNow();
            try { Files.deleteIfExists(outDir.resolve(configFile)); } catch (IOException ignored) { /* best effort */ }
        }

        BusinessFlowRun fresh = runs.findById(run.getId()).orElse(run);
        if (fresh.getStatus() == ReconStatus.FAILED) return;

        if (result.timedOut()) {
            fail(run, "Timed out after " + eng.getFlowTimeoutMinutes() + " minutes.");
            return;
        }
        if (result.exitCode() != 0) {
            fail(run, "Flow tool exited with code " + result.exitCode() + ": " + brief(result.outputTail()));
            return;
        }

        Path resultFile = outDir.resolve("flow-result.json");
        if (!Files.exists(resultFile)) {
            fail(run, "Flow tool finished but produced no result file.");
            return;
        }
        JsonNode root2;
        try {
            root2 = JSON.readTree(resultFile.toFile());
        } catch (IOException ex) {
            fail(run, "Flow result could not be parsed.");
            return;
        }

        ingest(run, target, re.authorization().getId(), identity, recipe, root2);
    }

    /** Best-effort: a half-written progress file or a transient DB hiccup never fails the run itself. */
    private void pollProgress(String runId, Path progressFile) {
        try {
            if (!Files.exists(progressFile)) return;
            JsonNode n = JSON.readTree(Files.readString(progressFile, StandardCharsets.UTF_8));
            int stepIndex = n.path("stepIndex").asInt(0);
            String description = n.path("description").asText(null);
            tx.<Void>execute(status -> {
                runs.findById(runId).ifPresent(r -> {
                    r.setCurrentStepIndex(stepIndex);
                    r.setCurrentStepDescription(description);
                    runs.save(r);
                });
                return null;
            });
        } catch (Exception ignored) {
            // best effort
        }
    }

    /** Package-private so the leak-scan/ingest path can be unit tested directly (see ReconWorker's own
     *  {@code ingestResult} for the same reasoning). */
    void ingest(BusinessFlowRun run, Target target, String authorizationId, TestIdentity identity,
               BusinessFlowRecipe recipe, JsonNode resultJson) {
        List<String> toolErrors = new ArrayList<>();
        for (JsonNode e : resultJson.path("errors")) toolErrors.add(e.asText());

        String extractedOrderId = textOrNull(resultJson, "extractedOrderId");
        String orderDetailUrl = textOrNull(resultJson, "orderDetailUrl");
        List<FlowLeakScanner.CapturedExchange> exchanges = readExchanges(resultJson);

        List<NormalizedFinding> toRecord = new ArrayList<>();
        for (var r : leakScanner.scanRawSecrets(exchanges)) {
            toRecord.add(rawSecretFinding(recipe, r));
        }

        // Cross-identity leak check: only meaningful once a second identity's SUCCEEDED run of the SAME
        // recipe also exists. Its own result file is re-read from its own (still-on-disk) work dir.
        BusinessFlowRun partner = runs.findByRecipeIdAndStatusOrderByCreatedAtDesc(recipe.getId(), ReconStatus.SUCCEEDED)
                .stream().filter(p -> !p.getIdentityId().equals(identity.getId())).findFirst().orElse(null);
        if (partner != null && partner.getWorkDir() != null) {
            TestIdentity partnerIdentity = identities.findById(partner.getIdentityId()).orElse(null);
            if (partnerIdentity != null) {
                List<FlowLeakScanner.CapturedExchange> partnerExchanges = readCapturedExchangesFromDisk(partner.getWorkDir());
                for (var r : leakScanner.scanCrossIdentityLeak(exchanges, identity.getLabel(), identity.getUsername(),
                        partnerIdentity.getLabel(), partnerIdentity.getUsername())) {
                    toRecord.add(crossLeakFinding(recipe, r));
                }
                for (var r : leakScanner.scanCrossIdentityLeak(partnerExchanges, partnerIdentity.getLabel(),
                        partnerIdentity.getUsername(), identity.getLabel(), identity.getUsername())) {
                    toRecord.add(crossLeakFinding(recipe, r));
                }
            }
        }

        int added = 0;
        if (!toRecord.isEmpty()) {
            final List<NormalizedFinding> findingsToRecord = toRecord;
            Integer result = tx.execute(status -> {
                ScanRun sr = new ScanRun(UUID.randomUUID().toString(), run.getEngagementId(), authorizationId,
                        target.getTechnology(), target.getValue(), ScanMode.ACTIVE, "business-flow");
                sr.setTargetId(target.getId());
                sr.setCategory(ScanCategory.WEB);
                sr.setPurpose("LOGIC_TEST");
                sr.setStartedAt(run.getStartedAt());
                sr.setWorkDir(run.getWorkDir());
                scanRuns.save(sr);
                int n = scanExecutor.ingest(sr, target, "business-flow", ScanMode.ACTIVE, findingsToRecord);
                sr.setFindingCount(findingsToRecord.size());
                sr.setStatus(ScanStatus.COMPLETED);
                sr.setEndedAt(Instant.now());
                scanRuns.save(sr);
                return n;
            });
            added = result == null ? 0 : result;
        }

        run.setExtractedOrderId(extractedOrderId);
        run.setOrderDetailUrl(orderDetailUrl);
        run.setCurrentStepIndex(run.getTotalSteps());
        run.setCurrentStepDescription("Finished");
        run.setStatus(ReconStatus.SUCCEEDED);
        run.setFinishedAt(Instant.now());
        if (!toolErrors.isEmpty()) run.setErrorSummary(brief(String.join(" | ", toolErrors)));
        runs.save(run);
        audit.record("worker", "business_flow.completed", "Target", target.getId(),
                "run=" + run.getId() + " orderIdCaptured=" + (extractedOrderId != null) + " findings=" + added);
    }

    private NormalizedFinding rawSecretFinding(BusinessFlowRecipe recipe, FlowLeakScanner.Result r) {
        String title = r.type() == FlowLeakScanner.LeakType.RAW_CVV
                ? "Guided flow: CVV echoed back in a response"
                : "Guided flow: raw card number in a response";
        return new NormalizedFinding("bizflow-" + r.type().name().toLowerCase(Locale.ROOT), title, r.severity(),
                recipe.getLabel() + " @ " + r.location(), r.description(),
                "Never return a full card number or any CVV in an API response, even against a sandboxed "
                        + "payment gateway; tokenize or mask it (e.g. last 4 digits only) before it reaches the client.",
                null);
    }

    private NormalizedFinding crossLeakFinding(BusinessFlowRecipe recipe, FlowLeakScanner.Result r) {
        return new NormalizedFinding("bizflow-cross-identity-leak", "Guided flow: another customer's data in a response",
                r.severity(), recipe.getLabel() + " @ " + r.location(), r.description(),
                "Check that every response is scoped to the authenticated caller's own account before it is "
                        + "returned; another customer's id/email/token must never appear in it.", null);
    }

    private List<FlowLeakScanner.CapturedExchange> readExchanges(JsonNode resultJson) {
        List<FlowLeakScanner.CapturedExchange> out = new ArrayList<>();
        for (JsonNode e : resultJson.path("capturedExchanges")) {
            out.add(new FlowLeakScanner.CapturedExchange(
                    e.path("stepIndex").asInt(-1), textOrNull(e, "method"), textOrNull(e, "url"),
                    e.path("status").isInt() ? e.path("status").asInt() : null, textOrNull(e, "body")));
        }
        return out;
    }

    private List<FlowLeakScanner.CapturedExchange> readCapturedExchangesFromDisk(String workDir) {
        try {
            Path f = Path.of(workDir).resolve("flow-result.json");
            if (!Files.exists(f)) return List.of();
            return readExchanges(JSON.readTree(f.toFile()));
        } catch (Exception ex) {
            return List.of();
        }
    }

    private void fail(BusinessFlowRun run, String message) {
        BusinessFlowRun fresh = runs.findById(run.getId()).orElse(run);
        if (fresh.getStatus() == ReconStatus.FAILED) return;
        run.setStatus(ReconStatus.FAILED);
        run.setFinishedAt(Instant.now());
        run.setErrorSummary(brief(message));
        runs.save(run);
        audit.record("worker", "business_flow.failed", "Target", run.getTargetId(),
                "run=" + run.getId() + " " + brief(message));
    }

    private static String textOrNull(JsonNode node, String field) {
        JsonNode v = node.path(field);
        return v.isMissingNode() || v.isNull() ? null : v.asText(null);
    }

    static String originOf(String url) {
        try {
            java.net.URI u = java.net.URI.create(url);
            String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
            String host = u.getHost() == null ? "" : u.getHost().toLowerCase(Locale.ROOT);
            int port = u.getPort();
            return scheme + "://" + host + (port > 0 ? ":" + port : "");
        } catch (Exception ex) {
            return "";
        }
    }

    private static String brief(String s) {
        if (s == null) return "";
        String t = s.replaceAll("\\s+", " ").strip();
        return t.length() <= 1000 ? t : t.substring(0, 997) + "...";
    }

    @PreDestroy
    void shutdown() {
        pool.shutdownNow();
    }
}
