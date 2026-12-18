package com.sentinelops.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sentinelops.config.AppProperties;
import com.sentinelops.entity.*;
import com.sentinelops.repository.DiscoveredEndpointRepository;
import com.sentinelops.repository.DiscoveredPageRepository;
import com.sentinelops.repository.ReconCrawlRepository;
import com.sentinelops.repository.ScanRunRepository;
import com.sentinelops.repository.TestIdentityRepository;
import com.sentinelops.service.logic.AdminPathProbe;
import com.sentinelops.service.logic.EndpointClassifier;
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
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Runs ONE claimed recon crawl (status RUNNING) to the end: builds a one-off Playwright-Java container
 * (same {@link DockerRunner} pipeline every other tool uses), parses its JSON output into
 * {@link DiscoveredPage}/{@link DiscoveredEndpoint} rows, and turns any structural secret/storage findings
 * into normal {@link Finding}s via {@link ScanExecutor#ingest}. Never follows a link off the target's own
 * origin and never submits any form besides the one explicit login step.
 *
 * <p>Right after every crawl, it also runs {@link AdminPathProbe} (GET-only, no identity needed) against
 * the target's own origin and folds any well-known admin path it finds into the same pages/endpoints
 * inventory a normal crawl observation would produce - no separate gate check, since it is read-only
 * traffic sent inside a crawl execution that was already gated.</p>
 */
@Component
public class ReconWorker {

    private static final Logger log = LoggerFactory.getLogger(ReconWorker.class);
    private static final ObjectMapper JSON = new ObjectMapper();

    private final ReconCrawlRepository crawls;
    private final DiscoveredPageRepository pages;
    private final DiscoveredEndpointRepository endpoints;
    private final TestIdentityRepository identities;
    private final AuthorizationGateService gate;
    private final DockerRunner docker;
    private final ScanExecutor scanExecutor;
    private final ScanRunRepository scanRuns;
    private final AuditService audit;
    private final AppProperties props;
    private final TransactionTemplate tx;
    private final EndpointClassifier classifier;
    private final AdminPathProbe adminPathProbe;
    private final ExecutorService pool;
    private final AtomicInteger active = new AtomicInteger();

    public ReconWorker(ReconCrawlRepository crawls, DiscoveredPageRepository pages,
                       DiscoveredEndpointRepository endpoints, TestIdentityRepository identities,
                       AuthorizationGateService gate, DockerRunner docker, ScanExecutor scanExecutor,
                       ScanRunRepository scanRuns, AuditService audit, AppProperties props, TransactionTemplate tx,
                       EndpointClassifier classifier, AdminPathProbe adminPathProbe) {
        this.crawls = crawls;
        this.pages = pages;
        this.endpoints = endpoints;
        this.identities = identities;
        this.gate = gate;
        this.docker = docker;
        this.scanExecutor = scanExecutor;
        this.scanRuns = scanRuns;
        this.audit = audit;
        this.props = props;
        this.tx = tx;
        this.classifier = classifier;
        this.adminPathProbe = adminPathProbe;
        this.pool = Executors.newFixedThreadPool(1, r -> {
            Thread t = new Thread(r, "recon-worker");
            t.setDaemon(true);
            return t;
        });
    }

    @Scheduled(fixedDelayString = "${sentinelops.scan.engine.poll-ms:5000}", initialDelay = 12000)
    public void poll() {
        if (!props.getScan().getEngine().isEnabled()) return;
        if (active.get() > 0) return; // one crawl at a time is plenty for a feature this new
        ReconCrawl next = crawls.findFirstByStatusOrderByCreatedAtAsc(ReconStatus.QUEUED).orElse(null);
        if (next == null) return;
        if (crawls.claim(next.getId(), Instant.now()) != 1) return; // someone else got it first
        active.incrementAndGet();
        String id = next.getId();
        pool.submit(() -> {
            try {
                execute(id);
            } catch (RuntimeException ex) {
                log.error("Recon crawl {} crashed", id, ex);
            } finally {
                active.decrementAndGet();
            }
        });
    }

    @EventListener(ApplicationReadyEvent.class)
    public void recoverInterrupted() {
        for (ReconCrawl c : crawls.findByStatus(ReconStatus.RUNNING)) {
            docker.kill(DockerRunner.containerName("recon", c.getId()));
            c.setStatus(ReconStatus.FAILED);
            c.setFinishedAt(Instant.now());
            c.setErrorSummary("Interrupted by a restart of the platform. Request the crawl again.");
            crawls.save(c);
        }
    }

    private void execute(String crawlId) {
        ReconCrawl crawl = crawls.findById(crawlId).orElse(null);
        if (crawl == null || crawl.getStatus() != ReconStatus.RUNNING) return;
        try {
            doExecute(crawl);
        } catch (IllegalArgumentException | IllegalStateException ex) {
            fail(crawl, ex.getMessage());
        } catch (IOException ex) {
            log.warn("Recon crawl {} I/O problem: {}", crawlId, ex.getMessage());
            fail(crawl, "Could not run or read the recon tool: " + brief(ex.getMessage()));
        } catch (Exception ex) {
            log.error("Recon crawl {} failed", crawlId, ex);
            fail(crawl, "Unexpected recon engine error (see server log).");
        }
    }

    private void doExecute(ReconCrawl crawl) throws IOException {
        var re = gate.evaluate(crawl.getEngagementId(), crawl.getTargetId(), ScanCategory.WEB, Instant.now());
        if (!re.allowed()) {
            fail(crawl, "Gate denied at execution: " + re.reason());
            return;
        }
        Target target = re.target();

        TestIdentity identity = null;
        if (crawl.getIdentityId() != null) {
            identity = identities.findById(crawl.getIdentityId()).orElse(null);
            if (identity == null || !identity.getTargetId().equals(target.getId())) {
                fail(crawl, "The stored test identity for this crawl no longer exists.");
                return;
            }
            if (!re.authorization().isAllowAuthenticated()) {
                fail(crawl, "The signed authorization no longer allows authenticated testing.");
                return;
            }
        }

        String host = target.getValue();
        String baseUrl = target.getBaseUrl() != null && !target.getBaseUrl().isBlank()
                ? target.getBaseUrl().trim() : "https://" + host;
        String origin = originOf(baseUrl);

        AppProperties.Engine eng = props.getScan().getEngine();
        Path root = Path.of(eng.getWorkDir()).toAbsolutePath();
        Files.createDirectories(root);
        Path outDir = root.resolve(crawl.getId());
        Files.createDirectories(outDir);
        outDir.toFile().setWritable(true, false);
        outDir.toFile().setReadable(true, false);
        outDir.toFile().setExecutable(true, false);
        crawl.setWorkDir(outDir.toString());
        crawls.save(crawl);

        ObjectNode config = JSON.createObjectNode();
        config.put("baseUrl", baseUrl);
        config.put("maxPages", eng.getReconMaxPages());
        config.put("timeoutSeconds", eng.getReconTimeoutMinutes() * 60);
        config.putArray("allowedOrigins").add(origin);
        if (identity != null) {
            String password = new SecretBox(props.getSecurity().getSecretKey()).decrypt(identity.getEncPassword());
            ObjectNode idNode = config.putObject("identity");
            idNode.put("loginUrl", identity.getLoginUrl());
            idNode.put("usernameField", identity.getUsernameField());
            idNode.put("passwordField", identity.getPasswordField());
            idNode.put("username", identity.getUsername());
            idNode.put("password", password);
            idNode.put("tokenPath", identity.getTokenPath());
            idNode.put("sessionType", identity.getSessionType().name());
        } else {
            config.putNull("identity");
        }

        String configFile = "recon-config.json";
        List<String> pins = target.isLab() || target.getKind() != TargetKind.DOMAIN ? List.of()
                : re.addresses().stream().filter(a -> a.matches("^[0-9]{1,3}(\\.[0-9]{1,3}){3}$")).toList();

        var spec = new DockerRunner.RunSpec(
                DockerRunner.containerName("recon", crawl.getId()),
                eng.getReconImage(),
                target.isLab() ? eng.getLabNetwork() : eng.getScanNetwork(),
                host, pins, outDir, "/out",
                // The image's own ENTRYPOINT is already "java -jar /app/recon-runner.jar"; this is just
                // its two CLI args (config path, output dir), not the invocation itself.
                List.of("/out/" + configFile, "/out"),
                Duration.ofMinutes(eng.getReconTimeoutMinutes()));

        audit.record("worker", "recon.worker_started", "Target", target.getId(),
                "crawl=" + crawl.getId() + " authenticated=" + (identity != null));

        com.sentinelops.service.scanner.CommandExecutor.Result result;
        try {
            Path cfg = outDir.resolve(configFile);
            Files.writeString(cfg, config.toString(), StandardCharsets.UTF_8);
            cfg.toFile().setReadable(true, false); // the container's unprivileged user must read it
            result = docker.run(spec);
        } finally {
            try { Files.deleteIfExists(outDir.resolve(configFile)); } catch (IOException ignored) { /* best effort */ }
        }

        ReconCrawl fresh = crawls.findById(crawl.getId()).orElse(crawl);
        if (fresh.getStatus() == ReconStatus.FAILED) return;

        if (result.timedOut()) {
            fail(crawl, "Timed out after " + eng.getReconTimeoutMinutes() + " minutes.");
            return;
        }
        if (result.exitCode() != 0) {
            fail(crawl, "Recon tool exited with code " + result.exitCode() + ": " + brief(result.outputTail()));
            return;
        }

        Path resultFile = outDir.resolve("recon-result.json");
        if (!Files.exists(resultFile)) {
            fail(crawl, "Recon tool finished but produced no result file.");
            return;
        }
        JsonNode root2;
        try {
            root2 = JSON.readTree(resultFile.toFile());
        } catch (IOException ex) {
            fail(crawl, "Recon result could not be parsed.");
            return;
        }

        int[] counts = tx.execute(status -> ingestResult(crawl, target, re.authorization().getId(), origin, root2));
        int[] adminCounts = probeAdminPaths(crawl, target, origin);
        counts[0] += adminCounts[0];
        counts[1] += adminCounts[1];

        List<String> toolErrors = new ArrayList<>();
        for (JsonNode e : root2.path("errors")) toolErrors.add(e.asText());

        crawl.setPagesDiscovered(counts[0]);
        crawl.setEndpointsDiscovered(counts[1]);
        crawl.setStatus(ReconStatus.SUCCEEDED);
        crawl.setFinishedAt(Instant.now());
        // Succeeded doesn't mean trouble-free: surface the recon tool's own non-fatal errors (e.g. a
        // failed login step) so it's visible in the UI instead of only in the server log.
        if (!toolErrors.isEmpty()) crawl.setErrorSummary(brief(String.join(" | ", toolErrors)));
        crawls.save(crawl);
        audit.record("worker", "recon.completed", "Target", target.getId(),
                "crawl=" + crawl.getId() + " pages=" + counts[0] + " endpoints=" + counts[1] + " findings=" + counts[2]);
    }

    /** Stores pages/endpoints and raises any structural findings. Returns {pages, endpoints, findingsAdded}.
     *  Package-private so the upsert/classification behavior can be unit tested directly. */
    int[] ingestResult(ReconCrawl crawl, Target target, String authorizationId, String origin, JsonNode result) {
        int pageCount = 0;
        for (JsonNode p : result.path("pages")) {
            String url = p.path("url").asText(null);
            if (url == null || url.isBlank() || !originOf(url).equalsIgnoreCase(origin)) continue;
            if (pages.existsByCrawlIdAndUrl(crawl.getId(), url)) continue;
            pages.save(new DiscoveredPage(UUID.randomUUID().toString(), crawl.getId(), target.getId(), url,
                    textOrNull(p, "title"), p.path("formsCount").asInt(0), textOrNull(p, "sourceLinkFrom")));
            pageCount++;
        }

        int endpointCount = 0;
        for (JsonNode e : result.path("endpoints")) {
            String method = e.path("method").asText("GET").toUpperCase(Locale.ROOT);
            String url = e.path("url").asText(null);
            if (url == null || url.isBlank() || !originOf(url).equalsIgnoreCase(origin)) continue;
            if (endpoints.existsByCrawlIdAndMethodAndUrl(crawl.getId(), method, url)) continue; // already seen in THIS crawl's own result

            boolean authIndicator = e.path("authIndicator").asBoolean(false);
            var classified = classifier.classify(method, url, authIndicator);

            DiscoveredEndpoint row = endpoints.findFirstByTargetIdAndMethodAndUrl(target.getId(), method, url).orElse(null);
            boolean isNew = row == null;
            if (isNew) {
                row = new DiscoveredEndpoint(UUID.randomUUID().toString(), crawl.getId(), target.getId(), method, url,
                        null, null, null, null, null, null, authIndicator, null);
            }
            row.setCrawlId(crawl.getId());
            row.setHeadersSummary(textOrNull(e, "requestHeadersSummary"));
            row.setQueryParams(textOrNull(e, "queryParams"));
            row.setPathParams(classified.pathParamsSummary());
            row.setRequestBodySchema(textOrNull(e, "requestBodySchema"));
            row.setResponseStatus(e.path("responseStatus").isInt() ? e.path("responseStatus").asInt() : null);
            row.setContentType(textOrNull(e, "contentType"));
            row.setResponseSchema(textOrNull(e, "responseSchema"));
            row.setAuthIndicator(authIndicator);
            row.setStateChanging(classified.stateChanging());
            row.setResourceBased(classified.resourceBased());
            row.setCallingPage(textOrNull(e, "callingPage"));
            row.setDiscoveredAt(Instant.now());
            // Only an authenticated call tells us who it belongs to; keep the previous owner otherwise
            // rather than erasing it just because a later, unauthenticated observation of the same URL occurred.
            if (authIndicator && crawl.getIdentityId() != null) row.setOwnerIdentityId(crawl.getIdentityId());
            endpoints.save(row);
            if (isNew) endpointCount++;
        }

        List<NormalizedFinding> findings = new ArrayList<>();
        for (JsonNode f : result.path("jsFindings")) {
            String type = f.path("findingType").asText("exposed-value");
            String file = f.path("file").asText("");
            findings.add(new NormalizedFinding("recon-js-" + type, "Recon: possible " + type + " in frontend JS",
                    Severity.LOW, file,
                    "The browser recon crawl's static analysis of a same-origin JavaScript file matched a pattern "
                            + "consistent with a \"" + type + "\". Only the finding type and file are recorded; the "
                            + "matched value itself is never stored. Manually confirm in the browser's dev tools "
                            + "before treating this as sensitive.",
                    "Move secrets/configuration out of client-shipped JavaScript into a server-side endpoint "
                            + "the authenticated session calls instead.", null));
        }
        for (JsonNode f : result.path("storageFindings")) {
            String storageType = f.path("storageType").asText("storage");
            String key = f.path("key").asText("");
            String issue = f.path("issue").asText("insecure storage");
            findings.add(new NormalizedFinding("recon-storage-" + storageType, "Recon: " + issue + " (" + storageType + ")",
                    Severity.MEDIUM, key,
                    "The browser recon crawl found a " + storageType + " entry named \"" + key + "\" whose name "
                            + "suggests sensitive content, with issue: " + issue + ". Only the key name and issue "
                            + "type are recorded; the stored value itself is never read into this finding.",
                    "Avoid keeping tokens/credentials in " + storageType + "; use httpOnly, Secure cookies or "
                            + "short-lived in-memory storage instead.", null));
        }
        for (JsonNode f : result.path("dataExposureFindings")) {
            String method = f.path("method").asText("GET");
            String url = f.path("url").asText("");
            String fieldName = f.path("fieldName").asText("");
            findings.add(new NormalizedFinding("recon-data-exposure", "Recon: possibly sensitive field \"" + fieldName
                    + "\" exposed in a response", Severity.MEDIUM, method + " " + url,
                    "The browser recon crawl's " + method + " " + url + " response includes a field named \""
                            + fieldName + "\", whose name suggests internal/business or personal data an ordinary "
                            + "authenticated caller should not see (e.g. a product listing exposing cost/margin, or "
                            + "another user's PII). Only the field name is recorded; the value itself is never read "
                            + "into this finding. Manually confirm the field's actual content and who can reach this "
                            + "endpoint before treating this as a real exposure.",
                    "Scope the response to only the fields the calling UI actually needs; move internal/business "
                            + "fields to an admin-only endpoint or strip them server-side before the response is sent.",
                    null));
        }
        for (JsonNode f : result.path("hiddenLinkFindings")) {
            String pageUrl = f.path("pageUrl").asText("");
            String hiddenUrl = f.path("hiddenUrl").asText("");
            findings.add(new NormalizedFinding("recon-hidden-link",
                    "Recon: hidden page content links to a URL not shown to visitors", Severity.MEDIUM, pageUrl,
                    "The browser recon crawl found HTML on " + pageUrl + " that is hidden from a normal visitor "
                            + "(display:none/visibility:hidden/the hidden attribute) but still contains a working "
                            + "link to " + hiddenUrl + " that is not reachable from anything visible on the page. "
                            + "Anyone who views the page's HTML source - not just the rendered page - can discover "
                            + "this URL, which may reveal internal paths, other customers'/tenants' identifiers, or "
                            + "admin functionality that was never meant to be reachable this way.",
                    "Remove links/URLs that should not be reachable from the page's HTML entirely rather than "
                            + "hiding them with CSS, and enforce server-side authorization on the destination "
                            + "regardless of how it was discovered.",
                    null));
        }

        int added = 0;
        if (!findings.isEmpty()) {
            ScanRun run = new ScanRun(UUID.randomUUID().toString(), crawl.getEngagementId(), authorizationId,
                    target.getTechnology(), target.getValue(), ScanMode.PASSIVE, "recon");
            run.setTargetId(target.getId());
            run.setCategory(ScanCategory.WEB);
            run.setPurpose("RECON");
            run.setStartedAt(crawl.getStartedAt());
            run.setWorkDir(crawl.getWorkDir());
            scanRuns.save(run); // the finding's scan_run_id foreign key needs a real row to point at
            added = scanExecutor.ingest(run, target, "recon", ScanMode.PASSIVE, findings);
            run.setFindingCount(findings.size());
            run.setStatus(ScanStatus.COMPLETED);
            run.setEndedAt(Instant.now());
            scanRuns.save(run);
        }

        return new int[] { pageCount, endpointCount, added };
    }

    /** Probes well-known admin paths against the target's own origin and folds any found into the same
     *  pages/endpoints inventory a normal crawl observation would produce. Returns {newPages, newEndpoints}.
     *  Package-private so it can be unit tested directly, matching {@link #ingestResult}. */
    int[] probeAdminPaths(ReconCrawl crawl, Target target, String origin) {
        List<AdminPathProbe.Finding> found;
        try {
            found = adminPathProbe.probe(origin);
        } catch (Exception ex) {
            log.warn("Admin-path probe for crawl {} failed: {}", crawl.getId(), ex.getMessage());
            return new int[] { 0, 0 };
        }

        int pageCount = 0, endpointCount = 0;
        for (AdminPathProbe.Finding f : found) {
            if (!pages.existsByCrawlIdAndUrl(crawl.getId(), f.url())) {
                pages.save(new DiscoveredPage(UUID.randomUUID().toString(), crawl.getId(), target.getId(), f.url(),
                        "Well-known admin path (" + f.note() + ")", 0, "well-known admin-path probe"));
                pageCount++;
            }

            DiscoveredEndpoint row = endpoints.findFirstByTargetIdAndMethodAndUrl(target.getId(), "GET", f.url()).orElse(null);
            boolean isNew = row == null;
            if (isNew) {
                row = new DiscoveredEndpoint(UUID.randomUUID().toString(), crawl.getId(), target.getId(), "GET",
                        f.url(), null, null, null, f.status(), null, null, false, "well-known admin-path probe");
            }
            row.setCrawlId(crawl.getId());
            row.setResponseStatus(f.status());
            row.setDiscoveredAt(Instant.now());
            endpoints.save(row);
            if (isNew) endpointCount++;
        }
        return new int[] { pageCount, endpointCount };
    }

    private void fail(ReconCrawl crawl, String message) {
        ReconCrawl fresh = crawls.findById(crawl.getId()).orElse(crawl);
        if (fresh.getStatus() == ReconStatus.FAILED) return;
        crawl.setStatus(ReconStatus.FAILED);
        crawl.setFinishedAt(Instant.now());
        crawl.setErrorSummary(brief(message));
        crawls.save(crawl);
        audit.record("worker", "recon.failed", "Target", crawl.getTargetId(), "crawl=" + crawl.getId() + " " + brief(message));
    }

    private static String textOrNull(JsonNode node, String field) {
        JsonNode v = node.path(field);
        return v.isMissingNode() || v.isNull() ? null : v.asText(null);
    }

    static String originOf(String url) {
        try {
            URI u = URI.create(url);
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
