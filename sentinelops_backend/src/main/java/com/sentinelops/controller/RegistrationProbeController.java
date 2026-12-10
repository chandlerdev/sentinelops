package com.sentinelops.controller;

import com.sentinelops.dto.RegistrationProbeDtos.RegistrationProbeRequest;
import com.sentinelops.service.LogicTestService;
import com.sentinelops.service.RegistrationProbeService;
import com.sentinelops.util.CurrentUser;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/** Category B: registration/account-abuse probes (REG-01/02/03; see PENTEST_COVERAGE_PLAN.md). */
@RestController
@RequestMapping("/api/engagements/{id}/targets/{tid}/registration-probes")
public class RegistrationProbeController {

    private final RegistrationProbeService probes;
    private final LogicTestService logic;

    public RegistrationProbeController(RegistrationProbeService probes, LogicTestService logic) {
        this.probes = probes;
        this.logic = logic;
    }

    @GetMapping
    public List<RegistrationProbeService.View> list(@PathVariable String id, @PathVariable String tid) {
        return probes.list(id, tid);
    }

    @PostMapping
    public ResponseEntity<RegistrationProbeService.View> create(@PathVariable String id, @PathVariable String tid,
                                                                   @Valid @RequestBody RegistrationProbeRequest r) {
        var v = probes.create(id, tid, r.label(), r.registerUrl(), r.method(), r.bodyTemplate(), CurrentUser.email());
        return ResponseEntity.status(201).body(v);
    }

    @DeleteMapping("/{probeId}")
    public ResponseEntity<Void> delete(@PathVariable String id, @PathVariable String tid, @PathVariable String probeId) {
        probes.delete(id, tid, probeId, CurrentUser.email());
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/{probeId}/run")
    public LogicTestService.RunResult run(@PathVariable String id, @PathVariable String tid, @PathVariable String probeId) {
        return logic.runRegistrationCheck(id, tid, probeId, CurrentUser.email());
    }
}
