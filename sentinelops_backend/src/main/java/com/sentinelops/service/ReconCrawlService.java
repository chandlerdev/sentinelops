package com.sentinelops.service;

import com.sentinelops.entity.*;
import com.sentinelops.exception.NotFoundException;
import com.sentinelops.repository.DiscoveredEndpointRepository;
import com.sentinelops.repository.DiscoveredPageRepository;
import com.sentinelops.repository.ReconCrawlRepository;
import com.sentinelops.service.scanner.LiveFrameReader;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Browser-based reconnaissance / API discovery engine (Playwright Java). Unlike the logic-test probes,
 * a crawl never sends an attack payload — it only navigates the target and observes normal traffic — so
 * it only needs the basic authorization gate for WEB, plus "allow authenticated" when a stored
 * {@link TestIdentity} is used to log in before crawling. The actual browser run happens in
 * {@link ReconWorker}; this service only validates the request and queues it.
 */
@Service
public class ReconCrawlService {

    public record View(String id, String engagementId, String targetId, String identityId, ReconStatus status,
                       Instant startedAt, Instant finishedAt, int pagesDiscovered, int endpointsDiscovered,
                       String errorSummary, String createdBy, Instant createdAt) {
        static View from(ReconCrawl c) {
            return new View(c.getId(), c.getEngagementId(), c.getTargetId(), c.getIdentityId(), c.getStatus(),
                    c.getStartedAt(), c.getFinishedAt(), c.getPagesDiscovered(), c.getEndpointsDiscovered(),
                    c.getErrorSummary(), c.getCreatedBy(), c.getCreatedAt());
        }
    }

    public record PageView(String id, String url, String title, int formsCount, String sourceLinkFrom,
                           Instant discoveredAt) {
        static PageView from(DiscoveredPage p) {
            return new PageView(p.getId(), p.getUrl(), p.getTitle(), p.getFormsCount(), p.getSourceLinkFrom(),
                    p.getDiscoveredAt());
        }
    }

    public record EndpointView(String id, String method, String url, String headersSummary, String queryParams,
                               String requestBodySchema, Integer responseStatus, String contentType,
                               String responseSchema, boolean authIndicator, String callingPage,
                               Instant discoveredAt) {
        static EndpointView from(DiscoveredEndpoint e) {
            return new EndpointView(e.getId(), e.getMethod(), e.getUrl(), e.getHeadersSummary(), e.getQueryParams(),
                    e.getRequestBodySchema(), e.getResponseStatus(), e.getContentType(), e.getResponseSchema(),
                    e.isAuthIndicator(), e.getCallingPage(), e.getDiscoveredAt());
        }
    }

    public record ExportView(View crawl, List<PageView> pages, List<EndpointView> endpoints) {}

    private final ReconCrawlRepository crawls;
    private final DiscoveredPageRepository pages;
    private final DiscoveredEndpointRepository endpoints;
    private final TestIdentityService identityLookup;
    private final AuthorizationGateService gate;
    private final AuditService audit;
    private final AccessService access;

    public ReconCrawlService(ReconCrawlRepository crawls, DiscoveredPageRepository pages,
                             DiscoveredEndpointRepository endpoints, TestIdentityService identityLookup,
                             AuthorizationGateService gate, AuditService audit, AccessService access) {
        this.crawls = crawls;
        this.pages = pages;
        this.endpoints = endpoints;
        this.identityLookup = identityLookup;
        this.gate = gate;
        this.audit = audit;
        this.access = access;
    }

    ReconCrawl crawl(String crawlId) {
        ReconCrawl c = crawls.findById(crawlId).orElseThrow(() -> new NotFoundException("Recon crawl not found"));
        access.requireEngagement(c.getEngagementId());
        return c;
    }

    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public View start(String engagementId, String targetId, String identityId, String actor) {
        Target target = identityLookup.target(engagementId, targetId);
        if (target.getKind() == TargetKind.CIDR) {
            throw new IllegalArgumentException("A range cannot be crawled; recon targets a single host.");
        }

        TestIdentity identity = null;
        if (identityId != null && !identityId.isBlank()) {
            identity = identityLookup.identity(targetId, identityId);
        }

        var result = gate.evaluate(engagementId, targetId, ScanCategory.WEB, Instant.now());
        if (!result.allowed()) {
            audit.record(actor, "recon.started", "Target", targetId, "denied: " + result.reason());
            throw new AccessDeniedException("Not permitted: " + result.reason());
        }
        if (identity != null && !result.authorization().isAllowAuthenticated()) {
            audit.record(actor, "recon.started", "Target", targetId,
                    "identity=" + identity.getLabel() + " denied: the signed authorization does not allow authenticated testing");
            throw new AccessDeniedException("Not permitted: the signed authorization does not allow authenticated testing.");
        }

        ReconCrawl c = new ReconCrawl(UUID.randomUUID().toString(), engagementId, targetId,
                identity == null ? null : identity.getId(), actor);
        crawls.save(c);
        audit.record(actor, "recon.started", "Target", targetId,
                "crawl=" + c.getId() + (identity == null ? " (unauthenticated)" : " identity=" + identity.getLabel()));
        return View.from(c);
    }

    @Transactional(readOnly = true)
    public List<View> list(String engagementId, String targetId) {
        identityLookup.target(engagementId, targetId);
        return crawls.findByTargetIdOrderByCreatedAtDesc(targetId).stream().map(View::from).toList();
    }

    @Transactional(readOnly = true)
    public View get(String crawlId) {
        return View.from(crawl(crawlId));
    }

    /**
     * Serves the crawl's current "watch it live" frame straight from its own work dir (see
     * {@link LiveFrameReader}) - the frame is never stored in the database, only ever overwritten on disk
     * by the recon-runner container. Returns {@code null} (caller should respond 204) if the crawl isn't
     * RUNNING, or no frame has landed yet.
     */
    @Transactional(readOnly = true)
    public byte[] liveFrame(String crawlId) {
        ReconCrawl c = crawl(crawlId);
        if (c.getStatus() != ReconStatus.RUNNING) return null;
        return LiveFrameReader.readLatestFrame(c.getWorkDir());
    }

    @Transactional(readOnly = true)
    public List<PageView> pages(String crawlId) {
        crawl(crawlId); // 404 if unknown
        return pages.findByCrawlIdOrderByDiscoveredAtAsc(crawlId).stream().map(PageView::from).toList();
    }

    @Transactional(readOnly = true)
    public List<EndpointView> endpoints(String crawlId) {
        crawl(crawlId);
        return endpoints.findByCrawlIdOrderByDiscoveredAtAsc(crawlId).stream().map(EndpointView::from).toList();
    }

    @Transactional(readOnly = true)
    public ExportView export(String crawlId) {
        ReconCrawl c = crawl(crawlId);
        return new ExportView(View.from(c),
                pages.findByCrawlIdOrderByDiscoveredAtAsc(crawlId).stream().map(PageView::from).toList(),
                endpoints.findByCrawlIdOrderByDiscoveredAtAsc(crawlId).stream().map(EndpointView::from).toList());
    }

    /**
     * Deletes a crawl and the pages/endpoints it discovered (DB cascade). Never touches Test Identities,
     * IDOR probes, or Findings — those are independent rows, not foreign-keyed to the crawl. Lets a tester
     * re-run a clean crawl with the SAME identity without recreating it.
     */
    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public void delete(String engagementId, String targetId, String crawlId, String actor) {
        ReconCrawl c = crawl(crawlId);
        if (!c.getTargetId().equals(targetId) || !c.getEngagementId().equals(engagementId)) {
            throw new NotFoundException("Recon crawl not found");
        }
        crawls.delete(c);
        audit.record(actor, "recon.deleted", "Target", targetId, "crawl=" + crawlId);
    }
}
