package com.sentinelops.controller;

import com.sentinelops.service.OrchestratorService;
import com.sentinelops.util.CurrentUser;
import org.springframework.web.bind.annotation.*;

/** "Run everything" button: chains scans + (optionally) login/auth/default-creds checks for one target. */
@RestController
@RequestMapping("/api/engagements/{id}/targets/{tid}/run-all")
public class OrchestratorController {

    public record RunAllRequest(String identityId) {}

    private final OrchestratorService orchestrator;

    public OrchestratorController(OrchestratorService orchestrator) {
        this.orchestrator = orchestrator;
    }

    @PostMapping
    public OrchestratorService.Summary run(@PathVariable String id, @PathVariable String tid,
                                           @RequestBody(required = false) RunAllRequest r) {
        return orchestrator.runAll(id, tid, r == null ? null : r.identityId(), CurrentUser.email());
    }
}
