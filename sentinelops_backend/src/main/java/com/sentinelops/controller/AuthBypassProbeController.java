package com.sentinelops.controller;

import com.sentinelops.dto.AuthBypassProbeDtos.AuthBypassProbeRequest;
import com.sentinelops.service.AuthBypassProbeService;
import com.sentinelops.service.LogicTestService;
import com.sentinelops.util.CurrentUser;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/** ACC-09: no-session forced-browsing admin access probes (see PENTEST_COVERAGE_PLAN.md). */
@RestController
@RequestMapping("/api/engagements/{id}/targets/{tid}/auth-bypass-probes")
public class AuthBypassProbeController {

    private final AuthBypassProbeService probes;
    private final LogicTestService logic;

    public AuthBypassProbeController(AuthBypassProbeService probes, LogicTestService logic) {
        this.probes = probes;
        this.logic = logic;
    }

    @GetMapping
    public List<AuthBypassProbeService.View> list(@PathVariable String id, @PathVariable String tid) {
        return probes.list(id, tid);
    }

    @PostMapping
    public ResponseEntity<AuthBypassProbeService.View> create(@PathVariable String id, @PathVariable String tid,
                                                                 @Valid @RequestBody AuthBypassProbeRequest r) {
        var v = probes.create(id, tid, r.label(), r.method(), r.url(), r.bodyTemplate(), CurrentUser.email());
        return ResponseEntity.status(201).body(v);
    }

    @DeleteMapping("/{probeId}")
    public ResponseEntity<Void> delete(@PathVariable String id, @PathVariable String tid, @PathVariable String probeId) {
        probes.delete(id, tid, probeId, CurrentUser.email());
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/{probeId}/run")
    public LogicTestService.RunResult run(@PathVariable String id, @PathVariable String tid, @PathVariable String probeId) {
        return logic.runAuthBypassCheck(id, tid, probeId, CurrentUser.email());
    }
}
