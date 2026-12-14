package com.sentinelops.controller;

import com.sentinelops.dto.ErrorDisclosureProbeDtos.ErrorDisclosureProbeRequest;
import com.sentinelops.service.ErrorDisclosureProbeService;
import com.sentinelops.service.LogicTestService;
import com.sentinelops.util.CurrentUser;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/** ERR-01/ERR-02: verbose error disclosure and parameter-count auth-bypass probes (see PENTEST_COVERAGE_PLAN.md). */
@RestController
@RequestMapping("/api/engagements/{id}/targets/{tid}/error-disclosure-probes")
public class ErrorDisclosureProbeController {

    private final ErrorDisclosureProbeService probes;
    private final LogicTestService logic;

    public ErrorDisclosureProbeController(ErrorDisclosureProbeService probes, LogicTestService logic) {
        this.probes = probes;
        this.logic = logic;
    }

    @GetMapping
    public List<ErrorDisclosureProbeService.View> list(@PathVariable String id, @PathVariable String tid) {
        return probes.list(id, tid);
    }

    @PostMapping
    public ResponseEntity<ErrorDisclosureProbeService.View> create(@PathVariable String id, @PathVariable String tid,
                                                                       @Valid @RequestBody ErrorDisclosureProbeRequest r) {
        var v = probes.create(id, tid, r.label(), r.method(), r.url(), CurrentUser.email());
        return ResponseEntity.status(201).body(v);
    }

    @DeleteMapping("/{probeId}")
    public ResponseEntity<Void> delete(@PathVariable String id, @PathVariable String tid, @PathVariable String probeId) {
        probes.delete(id, tid, probeId, CurrentUser.email());
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/{probeId}/run")
    public LogicTestService.RunResult run(@PathVariable String id, @PathVariable String tid, @PathVariable String probeId) {
        return logic.runErrorDisclosureCheck(id, tid, probeId, CurrentUser.email());
    }
}
