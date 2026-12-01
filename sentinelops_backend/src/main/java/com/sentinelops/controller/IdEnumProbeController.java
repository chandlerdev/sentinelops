package com.sentinelops.controller;

import com.sentinelops.dto.IdEnumProbeDtos.IdEnumProbeRequest;
import com.sentinelops.service.IdEnumProbeService;
import com.sentinelops.service.LogicTestService;
import com.sentinelops.util.CurrentUser;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/** ACC-07: sequential/incremental id enumeration probes (see PENTEST_COVERAGE_PLAN.md). */
@RestController
@RequestMapping("/api/engagements/{id}/targets/{tid}/id-enum-probes")
public class IdEnumProbeController {

    private final IdEnumProbeService probes;
    private final LogicTestService logic;

    public IdEnumProbeController(IdEnumProbeService probes, LogicTestService logic) {
        this.probes = probes;
        this.logic = logic;
    }

    @GetMapping
    public List<IdEnumProbeService.View> list(@PathVariable String id, @PathVariable String tid) {
        return probes.list(id, tid);
    }

    @PostMapping
    public ResponseEntity<IdEnumProbeService.View> create(@PathVariable String id, @PathVariable String tid,
                                                           @Valid @RequestBody IdEnumProbeRequest r) {
        var v = probes.create(id, tid, r.label(), r.urlTemplate(), r.identityId(), r.idPath(), r.idRange(),
                CurrentUser.email());
        return ResponseEntity.status(201).body(v);
    }

    @DeleteMapping("/{probeId}")
    public ResponseEntity<Void> delete(@PathVariable String id, @PathVariable String tid, @PathVariable String probeId) {
        probes.delete(id, tid, probeId, CurrentUser.email());
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/{probeId}/run")
    public LogicTestService.RunResult run(@PathVariable String id, @PathVariable String tid, @PathVariable String probeId) {
        return logic.runIdEnumCheck(id, tid, probeId, CurrentUser.email());
    }
}
