package com.sentinelops.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelops.config.AppProperties;
import com.sentinelops.entity.*;
import com.sentinelops.repository.*;
import com.sentinelops.service.logic.AdminPathProbe;
import com.sentinelops.service.logic.EndpointClassifier;
import com.sentinelops.service.scanner.DockerRunner;
import org.junit.jupiter.api.Test;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/**
 * {@link ReconWorker#ingestResult} is the upsert/classification path behind the API inventory: a
 * re-crawl of the same target+method+url must update the existing {@link DiscoveredEndpoint} row rather
 * than inserting a duplicate (see EndpointInventoryService, which depends on one row per endpoint).
 */
class ReconWorkerIngestTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private ReconWorker worker(DiscoveredEndpointRepository endpoints, DiscoveredPageRepository pages) {
        return new ReconWorker(mock(ReconCrawlRepository.class), pages, endpoints, mock(TestIdentityRepository.class),
                mock(AuthorizationGateService.class), mock(DockerRunner.class), mock(ScanExecutor.class),
                mock(ScanRunRepository.class), mock(AuditService.class), new AppProperties(),
                mock(TransactionTemplate.class), new EndpointClassifier(), mock(AdminPathProbe.class));
    }

    @Test
    void reCrawlingTheSameEndpointUpdatesTheExistingRowInsteadOfInsertingADuplicate() throws Exception {
        var endpoints = mock(DiscoveredEndpointRepository.class);
        var pages = mock(DiscoveredPageRepository.class);
        var worker = worker(endpoints, pages);

        Target target = new Target("t1", "e1", TargetKind.DOMAIN, "zmartrestpro.desss-portfolio.com", "tess");
        String url = "https://zmartrestpro.desss-portfolio.com/api/v1/orders/123";
        var resultJson = JSON.readTree("{\"pages\":[],\"endpoints\":[{\"method\":\"GET\",\"url\":\"" + url
                + "\",\"authIndicator\":true,\"responseStatus\":200}],\"jsFindings\":[],\"storageFindings\":[]}");

        DiscoveredEndpoint[] saved = new DiscoveredEndpoint[1];
        when(endpoints.save(any())).thenAnswer(inv -> { saved[0] = inv.getArgument(0); return saved[0]; });

        // Crawl 1: authenticated identity "idA" observes this endpoint for the first time.
        ReconCrawl crawl1 = new ReconCrawl("c1", "e1", "t1", "idA", "tess");
        when(endpoints.findFirstByTargetIdAndMethodAndUrl("t1", "GET", url)).thenReturn(Optional.empty());

        int[] counts1 = worker.ingestResult(crawl1, target, "auth1", "https://zmartrestpro.desss-portfolio.com", resultJson);
        assertEquals(1, counts1[1], "first observation must count as a newly discovered endpoint");
        assertNotNull(saved[0]);
        assertTrue(saved[0].isResourceBased());
        assertEquals("idA", saved[0].getOwnerIdentityId());
        assertEquals("id=123", saved[0].getPathParams());
        String firstRowId = saved[0].getId();

        // Crawl 2: the same target+method+url is observed again - the repository now returns the row crawl 1 made.
        when(endpoints.findFirstByTargetIdAndMethodAndUrl("t1", "GET", url)).thenReturn(Optional.of(saved[0]));
        ReconCrawl crawl2 = new ReconCrawl("c2", "e1", "t1", "idA", "tess");

        int[] counts2 = worker.ingestResult(crawl2, target, "auth1", "https://zmartrestpro.desss-portfolio.com", resultJson);
        assertEquals(0, counts2[1], "an already-known endpoint must not be counted as newly discovered again");
        assertEquals(firstRowId, saved[0].getId(), "the existing row must be updated in place, not replaced");
        assertEquals("c2", saved[0].getCrawlId(), "the row should now point at the crawl that most recently saw it");
        verify(endpoints, times(2)).save(any());
    }

    @Test
    void aSessionScopedEndpointIsStoredButNeverMarkedResourceBasedEvenWhenAuthenticated() throws Exception {
        var endpoints = mock(DiscoveredEndpointRepository.class);
        var pages = mock(DiscoveredPageRepository.class);
        var worker = worker(endpoints, pages);

        Target target = new Target("t1", "e1", TargetKind.DOMAIN, "zmartrestpro.desss-portfolio.com", "tess");
        String url = "https://zmartrestpro.desss-portfolio.com/api/v1/cart";
        var resultJson = JSON.readTree("{\"pages\":[],\"endpoints\":[{\"method\":\"GET\",\"url\":\"" + url
                + "\",\"authIndicator\":true,\"responseStatus\":200}],\"jsFindings\":[],\"storageFindings\":[]}");
        when(endpoints.findFirstByTargetIdAndMethodAndUrl("t1", "GET", url)).thenReturn(Optional.empty());

        DiscoveredEndpoint[] saved = new DiscoveredEndpoint[1];
        when(endpoints.save(any())).thenAnswer(inv -> { saved[0] = inv.getArgument(0); return saved[0]; });

        ReconCrawl crawl = new ReconCrawl("c1", "e1", "t1", "idA", "tess");
        worker.ingestResult(crawl, target, "auth1", "https://zmartrestpro.desss-portfolio.com", resultJson);

        assertFalse(saved[0].isResourceBased());
    }

    @Test
    void aHiddenLinkFindingFromTheCrawlBecomesANormalizedFinding() throws Exception {
        var endpoints = mock(DiscoveredEndpointRepository.class);
        var pages = mock(DiscoveredPageRepository.class);
        var scanExecutor = mock(ScanExecutor.class);
        var scanRuns = mock(ScanRunRepository.class);
        var worker = new ReconWorker(mock(ReconCrawlRepository.class), pages, endpoints, mock(TestIdentityRepository.class),
                mock(AuthorizationGateService.class), mock(DockerRunner.class), scanExecutor,
                scanRuns, mock(AuditService.class), new AppProperties(),
                mock(TransactionTemplate.class), new EndpointClassifier(), mock(AdminPathProbe.class));

        Target target = new Target("t1", "e1", TargetKind.DOMAIN, "zmartrestpro.desss-portfolio.com", "tess");
        var resultJson = JSON.readTree("{\"pages\":[],\"endpoints\":[],\"jsFindings\":[],\"storageFindings\":[],"
                + "\"hiddenLinkFindings\":[{\"pageUrl\":\"https://zmartrestpro.desss-portfolio.com/login\","
                + "\"hiddenUrl\":\"https://zmartrestpro.desss-portfolio.com/admin/other-tenant\"}]}");

        ReconCrawl crawl = new ReconCrawl("c1", "e1", "t1", null, "tess");
        worker.ingestResult(crawl, target, "auth1", "https://zmartrestpro.desss-portfolio.com", resultJson);

        verify(scanExecutor).ingest(any(), eq(target), eq("recon"), eq(ScanMode.PASSIVE), argThat(findings ->
                findings.size() == 1 && findings.get(0).ruleId().equals("recon-hidden-link")
                        && findings.get(0).description().contains("https://zmartrestpro.desss-portfolio.com/admin/other-tenant")));
    }

    @Test
    void anAdminPathFoundByTheProbeIsAddedToBothThePageAndEndpointInventory() throws Exception {
        var endpoints = mock(DiscoveredEndpointRepository.class);
        var pages = mock(DiscoveredPageRepository.class);
        var adminPathProbe = mock(AdminPathProbe.class);
        var worker = new ReconWorker(mock(ReconCrawlRepository.class), pages, endpoints, mock(TestIdentityRepository.class),
                mock(AuthorizationGateService.class), mock(DockerRunner.class), mock(ScanExecutor.class),
                mock(ScanRunRepository.class), mock(AuditService.class), new AppProperties(),
                mock(TransactionTemplate.class), new EndpointClassifier(), adminPathProbe);

        Target target = new Target("t1", "e1", TargetKind.DOMAIN, "zmartrestpro.desss-portfolio.com", "tess");
        String url = "https://zmartrestpro.desss-portfolio.com/admin";
        when(adminPathProbe.probe("https://zmartrestpro.desss-portfolio.com")).thenReturn(
                java.util.List.of(new AdminPathProbe.Finding("/admin", url, 401, "Exists and is protected (HTTP 401).")));
        when(endpoints.findFirstByTargetIdAndMethodAndUrl("t1", "GET", url)).thenReturn(Optional.empty());

        ReconCrawl crawl1 = new ReconCrawl("c1", "e1", "t1", null, "tess");
        int[] counts1 = worker.probeAdminPaths(crawl1, target, "https://zmartrestpro.desss-portfolio.com");

        assertEquals(1, counts1[0], "a never-before-seen admin path must count as a new page");
        assertEquals(1, counts1[1], "a never-before-seen admin path must count as a new endpoint");
        verify(pages).save(argThat(p -> p.getUrl().equals(url) && "well-known admin-path probe".equals(p.getSourceLinkFrom())));

        DiscoveredEndpoint[] saved = new DiscoveredEndpoint[1];
        verify(endpoints).save(argThat(e -> { saved[0] = e; return e.getUrl().equals(url) && e.getMethod().equals("GET"); }));

        // A second crawl observing the same admin path must update the existing row, not insert a duplicate.
        when(endpoints.findFirstByTargetIdAndMethodAndUrl("t1", "GET", url)).thenReturn(Optional.of(saved[0]));
        when(pages.existsByCrawlIdAndUrl("c2", url)).thenReturn(false);
        ReconCrawl crawl2 = new ReconCrawl("c2", "e1", "t1", null, "tess");
        int[] counts2 = worker.probeAdminPaths(crawl2, target, "https://zmartrestpro.desss-portfolio.com");

        assertEquals(0, counts2[1], "an already-known admin endpoint must not be counted as newly discovered again");
    }
}
