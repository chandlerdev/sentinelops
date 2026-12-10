package com.sentinelops.controller;

import com.sentinelops.dto.PrivEscProbeDtos.PrivEscProbeRequest;
import com.sentinelops.service.LogicTestService;
import com.sentinelops.service.PrivEscProbeService;
import com.sentinelops.util.CurrentUser;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/** ACC-02 / ACC-08: vertical privilege escalation and HTTP method tampering probes (see PENTEST_COVERAGE_PLAN.md). */
@RestController
@RequestMapping("/api/engagements/{id}/targets/{tid}/priv-esc-probes")
public class PrivEscProbeController {

    private final PrivEscProbeService probes;
    private final LogicTestService logic;

    public PrivEscProbeController(PrivEscProbeService probes, LogicTestService logic) {
        this.probes = probes;
        this.logic = logic;
    }

    @GetMapping
    public List<PrivEscProbeService.View> list(@PathVariable String id, @PathVariable String tid) {
        return probes.list(id, tid);
    }

    @PostMapping
    public ResponseEntity<PrivEscProbeService.View> create(@PathVariable String id, @PathVariable String tid,
                                                             @Valid @RequestBody PrivEscProbeRequest r) {
        var v = probes.create(id, tid, r.label(), r.identityId(), r.method(), r.url(), r.bodyTemplate(), CurrentUser.email());
        return ResponseEntity.status(201).body(v);
    }

    @DeleteMapping("/{probeId}")
    public ResponseEntity<Void> delete(@PathVariable String id, @PathVariable String tid, @PathVariable String probeId) {
        probes.delete(id, tid, probeId, CurrentUser.email());
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/{probeId}/run")
    public LogicTestService.RunResult run(@PathVariable String id, @PathVariable String tid, @PathVariable String probeId) {
        return logic.runPrivEscCheck(id, tid, probeId, CurrentUser.email());
    }
}
