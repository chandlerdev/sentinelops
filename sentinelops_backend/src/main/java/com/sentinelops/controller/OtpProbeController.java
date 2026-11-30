package com.sentinelops.controller;

import com.sentinelops.dto.OtpProbeDtos.OtpProbeRequest;
import com.sentinelops.service.LogicTestService;
import com.sentinelops.service.OtpProbeService;
import com.sentinelops.util.CurrentUser;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/** OTP / email-verification probes: response-leak, wrong-code, reuse and expiry checks (see PENTEST_COVERAGE_PLAN.md). */
@RestController
@RequestMapping("/api/engagements/{id}/targets/{tid}/otp-probes")
public class OtpProbeController {

    private final OtpProbeService probes;
    private final LogicTestService logic;

    public OtpProbeController(OtpProbeService probes, LogicTestService logic) {
        this.probes = probes;
        this.logic = logic;
    }

    @GetMapping
    public List<OtpProbeService.View> list(@PathVariable String id, @PathVariable String tid) {
        return probes.list(id, tid);
    }

    @PostMapping
    public ResponseEntity<OtpProbeService.View> create(@PathVariable String id, @PathVariable String tid,
                                                        @Valid @RequestBody OtpProbeRequest r) {
        var v = probes.create(id, tid, r.label(), r.sendOtpUrl(), r.sendOtpMethod(), r.sendOtpBodyTemplate(),
                r.verifyOtpUrl(), r.verifyOtpMethod(), r.verifyOtpBodyTemplate(), r.expiryWaitSeconds(), CurrentUser.email());
        return ResponseEntity.status(201).body(v);
    }

    @DeleteMapping("/{probeId}")
    public ResponseEntity<Void> delete(@PathVariable String id, @PathVariable String tid, @PathVariable String probeId) {
        probes.delete(id, tid, probeId, CurrentUser.email());
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/{probeId}/run")
    public LogicTestService.RunResult run(@PathVariable String id, @PathVariable String tid, @PathVariable String probeId) {
        return logic.runOtpCheck(id, tid, probeId, CurrentUser.email());
    }
}
