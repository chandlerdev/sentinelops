package com.sentinelops.controller;

import com.sentinelops.dto.TargetDtos.*;
import com.sentinelops.service.LogicTestService;
import com.sentinelops.service.ScanService;
import com.sentinelops.service.TargetService;
import com.sentinelops.util.CurrentUser;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/** Targets of an engagement and the dry-run authorization-gate check. */
@RestController
@RequestMapping("/api/engagements/{engagementId}/targets")
public class TargetController {

    private final TargetService targets;
    private final ScanService scans;
    private final LogicTestService logic;

    public TargetController(TargetService targets, ScanService scans, LogicTestService logic) {
        this.targets = targets;
        this.scans = scans;
        this.logic = logic;
    }

    /** Phase 5 (NET-09): SPF/DMARC hygiene for a domain target. See PENTEST_COVERAGE_PLAN.md. */
    @PostMapping("/{targetId}/dns-hygiene-check")
    public LogicTestService.RunResult dnsHygiene(@PathVariable String engagementId, @PathVariable String targetId) {
        return logic.runDnsHygieneCheck(engagementId, targetId, CurrentUser.email());
    }

    @GetMapping
    public List<TargetView> list(@PathVariable String engagementId) {
        return targets.list(engagementId).stream().map(TargetView::from).toList();
    }

    @PostMapping
    public ResponseEntity<TargetView> register(@PathVariable String engagementId, @Valid @RequestBody TargetRequest req) {
        var t = targets.register(engagementId, req.value(), req.baseUrl(), req.label(), req.technology(),
                req.lab(), req.sharedHostException(), CurrentUser.email());
        return ResponseEntity.status(201).body(TargetView.from(t));
    }

    @GetMapping("/{targetId}")
    public TargetView get(@PathVariable String engagementId, @PathVariable String targetId) {
        return TargetView.from(targets.get(targetId));
    }

    /** Dry run: evaluates the gate exactly as a real scan would, without starting a scan. */
    @PostMapping("/{targetId}/gate-check")
    public GateCheckView gateCheck(@PathVariable String engagementId, @PathVariable String targetId,
                                   @Valid @RequestBody GateCheckRequest req) {
        var r = scans.checkGate(engagementId, targetId, req.category(), req.mode(), CurrentUser.email());
        return new GateCheckView(r.allowed(), r.reason(), r.resolvedAddresses(), r.effectiveMode());
    }
}
