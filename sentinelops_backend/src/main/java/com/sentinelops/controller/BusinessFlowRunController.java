package com.sentinelops.controller;

import com.sentinelops.dto.BusinessFlowDtos.RunRequest;
import com.sentinelops.service.BusinessFlowRunService;
import com.sentinelops.util.CurrentUser;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/**
 * Guided Business Flow runs: starting one always requires an explicit API call from the tester (a button
 * click) — nothing scheduled/automatic. See {@link BusinessFlowRunService}.
 */
@RestController
@RequestMapping("/api")
public class BusinessFlowRunController {

    private final BusinessFlowRunService runs;

    public BusinessFlowRunController(BusinessFlowRunService runs) {
        this.runs = runs;
    }

    @PostMapping("/engagements/{id}/targets/{tid}/business-flows/{recipeId}/runs")
    public ResponseEntity<BusinessFlowRunService.View> start(@PathVariable String id, @PathVariable String tid,
                                                              @PathVariable String recipeId,
                                                              @Valid @RequestBody RunRequest r) {
        var v = runs.start(id, tid, recipeId, r.identityId(), CurrentUser.email());
        return ResponseEntity.status(202).body(v);
    }

    @GetMapping("/engagements/{id}/targets/{tid}/business-flows/{recipeId}/runs")
    public List<BusinessFlowRunService.View> list(@PathVariable String id, @PathVariable String tid,
                                                   @PathVariable String recipeId) {
        return runs.list(id, tid, recipeId);
    }

    @GetMapping("/business-flow-runs/{runId}")
    public BusinessFlowRunService.View get(@PathVariable String runId) {
        return runs.get(runId);
    }

    @PostMapping("/engagements/{id}/targets/{tid}/business-flows/{recipeId}/cross-check-idor")
    public BusinessFlowRunService.CrossCheckResult crossCheckIdor(@PathVariable String id, @PathVariable String tid,
                                                                   @PathVariable String recipeId) {
        return runs.crossCheckIdor(id, tid, recipeId, CurrentUser.email());
    }

    /** "Watch it live" slideshow frame: the single latest JPEG captured by the recon-runner container
     *  while this run is RUNNING, re-read from disk on every call. 204 if there's no frame yet (or the
     *  run isn't RUNNING) so the frontend can show a placeholder instead of a broken image. */
    @GetMapping("/business-flow-runs/{runId}/live-frame")
    public ResponseEntity<byte[]> liveFrame(@PathVariable String runId) {
        byte[] frame = runs.liveFrame(runId);
        if (frame == null) {
            return ResponseEntity.noContent().header(HttpHeaders.CACHE_CONTROL, "no-store").build();
        }
        return ResponseEntity.ok()
                .contentType(MediaType.IMAGE_JPEG)
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(frame);
    }
}
