package com.sentinelops.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelops.config.AppProperties;
import com.sentinelops.entity.*;
import com.sentinelops.repository.*;
import com.sentinelops.service.logic.FlowLeakScanner;
import com.sentinelops.service.scanner.DockerRunner;
import com.sentinelops.service.scanner.NormalizedFinding;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.*;

/**
 * {@link BusinessFlowWorker#ingest} is the leak-scan/finding path behind a guided flow run: it must pull
 * the extracted order id and captured exchanges out of the flow tool's own result JSON, run the raw-secret
 * leak check immediately, and mark the run SUCCEEDED - all without a real Docker container (mocked here,
 * same approach as ReconWorkerIngestTest for the recon crawl).
 */
class BusinessFlowWorkerIngestTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private BusinessFlowWorker worker(BusinessFlowRunRepository runs, ScanExecutor scanExecutor,
                                      TransactionTemplate tx) {
        return new BusinessFlowWorker(runs, mock(BusinessFlowRecipeRepository.class),
                mock(TestIdentityRepository.class), mock(AuthorizationGateService.class), mock(DockerRunner.class),
                scanExecutor, mock(ScanRunRepository.class), mock(AuditService.class), new AppProperties(), tx,
                new FlowLeakScanner());
    }

    private TestIdentity identity(String id, String targetId, String username) {
        return new TestIdentity(id, targetId, "User", "https://app.example.com/login", "email", "password",
                username, "enc", "token", SessionType.HEADER_BEARER, null, null, "POST", null, null, null, null, "tess");
    }

    @SuppressWarnings("unchecked")
    private TransactionTemplate passthroughTx() {
        TransactionTemplate tx = mock(TransactionTemplate.class);
        when(tx.execute(any())).thenAnswer(inv -> {
            org.springframework.transaction.support.TransactionCallback<?> cb = inv.getArgument(0);
            return cb.doInTransaction(null);
        });
        return tx;
    }

    @Test
    void successfulRunRecordsTheExtractedOrderIdAndMarksTheRunSucceeded() throws Exception {
        var runs = mock(BusinessFlowRunRepository.class);
        var scanExecutor = mock(ScanExecutor.class);
        var identities = mock(TestIdentityRepository.class);
        var worker = new BusinessFlowWorker(runs, mock(BusinessFlowRecipeRepository.class), identities,
                mock(AuthorizationGateService.class), mock(DockerRunner.class), scanExecutor,
                mock(ScanRunRepository.class), mock(AuditService.class), new AppProperties(), passthroughTx(),
                new FlowLeakScanner());

        when(runs.findByRecipeIdAndStatusOrderByCreatedAtDesc(any(), any())).thenReturn(List.of());

        Target target = new Target("t1", "e1", TargetKind.DOMAIN, "zmartrestpro.desss-portfolio.com", "tess");
        BusinessFlowRun run = new BusinessFlowRun("run1", "e1", "t1", "r1", "idA", 3, "tess");
        BusinessFlowRecipe recipe = new BusinessFlowRecipe("r1", "t1", "Checkout",
                "[{\"action\":\"click\",\"selector\":\"text=Checkout\"}]", "order.id", "tess");
        TestIdentity identityA = identity("idA", "t1", "a@example.com");

        var resultJson = JSON.readTree("{\"stepsExecuted\":3,\"extractedOrderId\":\"901\","
                + "\"orderDetailUrl\":\"https://zmartrestpro.desss-portfolio.com/api/orders/901\","
                + "\"capturedExchanges\":[{\"stepIndex\":-1,\"method\":\"POST\",\"url\":\"https://zmartrestpro.desss-portfolio.com/api/login\",\"status\":200,\"body\":\"{\\\"token\\\":\\\"abc\\\"}\"}],"
                + "\"errors\":[]}");

        worker.ingest(run, target, "auth1", identityA, recipe, resultJson);

        assertEquals(ReconStatus.SUCCEEDED, run.getStatus());
        assertEquals("901", run.getExtractedOrderId());
        assertEquals("https://zmartrestpro.desss-portfolio.com/api/orders/901", run.getOrderDetailUrl());
        verify(runs).save(run);
        verifyNoInteractions(scanExecutor); // no leak findings in this clean capture
    }

    @Test
    void aRawCardNumberInACapturedResponseBecomesAFinding() throws Exception {
        var runs = mock(BusinessFlowRunRepository.class);
        var scanExecutor = mock(ScanExecutor.class);
        when(scanExecutor.ingest(any(), any(), any(), any(), anyList())).thenReturn(1);
        var identities = mock(TestIdentityRepository.class);
        var scanRuns = mock(ScanRunRepository.class);
        when(scanRuns.save(any())).thenAnswer(inv -> inv.getArgument(0));
        var worker = new BusinessFlowWorker(runs, mock(BusinessFlowRecipeRepository.class), identities,
                mock(AuthorizationGateService.class), mock(DockerRunner.class), scanExecutor, scanRuns,
                mock(AuditService.class), new AppProperties(), passthroughTx(), new FlowLeakScanner());

        when(runs.findByRecipeIdAndStatusOrderByCreatedAtDesc(any(), any())).thenReturn(List.of());

        Target target = new Target("t1", "e1", TargetKind.DOMAIN, "zmartrestpro.desss-portfolio.com", "tess");
        BusinessFlowRun run = new BusinessFlowRun("run1", "e1", "t1", "r1", "idA", 3, "tess");
        BusinessFlowRecipe recipe = new BusinessFlowRecipe("r1", "t1", "Checkout",
                "[{\"action\":\"click\",\"selector\":\"text=Checkout\"}]", "id", "tess");
        TestIdentity identityA = identity("idA", "t1", "a@example.com");

        var resultJson = JSON.readTree("{\"stepsExecuted\":3,\"extractedOrderId\":\"901\","
                + "\"capturedExchanges\":[{\"stepIndex\":3,\"method\":\"POST\",\"url\":\"https://zmartrestpro.desss-portfolio.com/api/checkout/confirm\",\"status\":200,"
                + "\"body\":\"{\\\"payment\\\":{\\\"cardNumber\\\":\\\"4242424242424242\\\"}}\"}],\"errors\":[]}");

        worker.ingest(run, target, "auth1", identityA, recipe, resultJson);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<NormalizedFinding>> captor = ArgumentCaptor.forClass(List.class);
        verify(scanExecutor).ingest(any(), any(), any(), any(), captor.capture());
        assertEquals(1, captor.getValue().size());
        assertFalse(captor.getValue().get(0).description().contains("4242424242424242"));
        assertEquals(ReconStatus.SUCCEEDED, run.getStatus());
    }
}
