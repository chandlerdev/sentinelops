package com.sentinelops.controller;

import com.sentinelops.service.ReconCrawlService;
import com.sentinelops.util.CurrentUser;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/** Browser-based reconnaissance / API discovery engine: see {@link ReconCrawlService}. */
@RestController
@RequestMapping("/api")
public class ReconController {

    public record StartRequest(String identityId) {}

    private final ReconCrawlService service;

    public ReconController(ReconCrawlService service) {
        this.service = service;
    }

    @PostMapping("/engagements/{id}/targets/{tid}/recon/start")
    public ResponseEntity<ReconCrawlService.View> start(@PathVariable String id, @PathVariable String tid,
                                                        @RequestBody(required = false) StartRequest req) {
        String identityId = req == null ? null : req.identityId();
        var v = service.start(id, tid, identityId, CurrentUser.email());
        return ResponseEntity.status(202).body(v);
    }

    @GetMapping("/engagements/{id}/targets/{tid}/recon")
    public List<ReconCrawlService.View> list(@PathVariable String id, @PathVariable String tid) {
        return service.list(id, tid);
    }

    /** Deletes a crawl + its pages/endpoints only; Test Identities, IDOR probes and Findings are untouched. */
    @DeleteMapping("/engagements/{id}/targets/{tid}/recon/{crawlId}")
    public ResponseEntity<Void> delete(@PathVariable String id, @PathVariable String tid, @PathVariable String crawlId) {
        service.delete(id, tid, crawlId, CurrentUser.email());
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/recon/{crawlId}")
    public ReconCrawlService.View get(@PathVariable String crawlId) {
        return service.get(crawlId);
    }

    @GetMapping("/recon/{crawlId}/pages")
    public List<ReconCrawlService.PageView> pages(@PathVariable String crawlId) {
        return service.pages(crawlId);
    }

    @GetMapping("/recon/{crawlId}/endpoints")
    public List<ReconCrawlService.EndpointView> endpoints(@PathVariable String crawlId) {
        return service.endpoints(crawlId);
    }

    @GetMapping("/recon/{crawlId}/export")
    public ReconCrawlService.ExportView export(@PathVariable String crawlId) {
        return service.export(crawlId);
    }

    /** "Watch it live" slideshow frame: the single latest JPEG captured by the recon-runner container
     *  while this crawl is RUNNING, re-read from disk on every call. 204 if there's no frame yet (or the
     *  crawl isn't RUNNING) so the frontend can show a placeholder instead of a broken image. */
    @GetMapping("/recon/{crawlId}/live-frame")
    public ResponseEntity<byte[]> liveFrame(@PathVariable String crawlId) {
        byte[] frame = service.liveFrame(crawlId);
        if (frame == null) {
            return ResponseEntity.noContent().header(HttpHeaders.CACHE_CONTROL, "no-store").build();
        }
        return ResponseEntity.ok()
                .contentType(MediaType.IMAGE_JPEG)
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(frame);
    }
}
