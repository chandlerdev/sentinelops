package com.sentinelops.controller;

import com.sentinelops.dto.WebAttackProbeDtos.WebAttackProbeRequest;
import com.sentinelops.service.LogicTestService;
import com.sentinelops.service.WebAttackProbeService;
import com.sentinelops.util.CurrentUser;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/** WATK-01..08: CORS, clickjacking, open redirect, forwarded-host trust, SSTI, CRLF injection, SSRF and
 *  token-binding probes (see PENTEST_COVERAGE_PLAN.md). */
@RestController
@RequestMapping("/api/engagements/{id}/targets/{tid}/web-attack-probes")
public class WebAttackProbeController {

    private final WebAttackProbeService probes;
    private final LogicTestService logic;

    public WebAttackProbeController(WebAttackProbeService probes, LogicTestService logic) {
        this.probes = probes;
        this.logic = logic;
    }

    @GetMapping
    public List<WebAttackProbeService.View> list(@PathVariable String id, @PathVariable String tid) {
        return probes.list(id, tid);
    }

    @PostMapping
    public ResponseEntity<WebAttackProbeService.View> create(@PathVariable String id, @PathVariable String tid,
                                                              @Valid @RequestBody WebAttackProbeRequest r) {
        var v = probes.create(id, tid, r.label(), r.checkType(), r.url(), r.httpMethod(), r.bodyTemplate(),
                r.targetField(), r.targetLocation(), r.probeValue(), CurrentUser.email());
        return ResponseEntity.status(201).body(v);
    }

    @DeleteMapping("/{probeId}")
    public ResponseEntity<Void> delete(@PathVariable String id, @PathVariable String tid, @PathVariable String probeId) {
        probes.delete(id, tid, probeId, CurrentUser.email());
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/{probeId}/run")
    public LogicTestService.RunResult run(@PathVariable String id, @PathVariable String tid, @PathVariable String probeId) {
        return logic.runWebAttackCheck(id, tid, probeId, CurrentUser.email());
    }
}
