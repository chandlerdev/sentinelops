package com.sentinelops.controller;

import com.sentinelops.dto.TestIdentityDtos.OtpLoginRequest;
import com.sentinelops.dto.TestIdentityDtos.RenameRequest;
import com.sentinelops.dto.TestIdentityDtos.TestIdentityRequest;
import com.sentinelops.dto.TestIdentityDtos.UpdateRequest;
import com.sentinelops.service.LogicTestService;
import com.sentinelops.service.TestIdentityService;
import com.sentinelops.util.CurrentUser;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/**
 * Phase 0 of the logic-testing engine: stored test accounts on a target's own login (see
 * PENTEST_COVERAGE_PLAN.md). Passwords are write-only, like scan credentials.
 */
@RestController
@RequestMapping("/api/engagements/{id}/targets/{tid}/identities")
public class TestIdentityController {

    private final TestIdentityService identities;
    private final LogicTestService logic;

    public TestIdentityController(TestIdentityService identities, LogicTestService logic) {
        this.identities = identities;
        this.logic = logic;
    }

    @GetMapping
    public List<TestIdentityService.View> list(@PathVariable String id, @PathVariable String tid) {
        return identities.list(id, tid);
    }

    @PostMapping
    public ResponseEntity<TestIdentityService.View> create(@PathVariable String id, @PathVariable String tid,
                                                           @Valid @RequestBody TestIdentityRequest r) {
        var v = identities.create(id, tid, r.label(), r.loginUrl(), r.usernameField(), r.passwordField(),
                r.username(), r.password(), r.tokenPath(), r.sessionType(), r.probeUrl(), r.logoutUrl(),
                r.logoutMethod(), r.otpVerifyUrl(), r.otpField(), r.otpChallengeField(), r.otpChallengeRequestField(),
                CurrentUser.email());
        return ResponseEntity.status(201).body(v);
    }

    @PutMapping("/{identityId}/label")
    public TestIdentityService.View rename(@PathVariable String id, @PathVariable String tid,
                                           @PathVariable String identityId, @Valid @RequestBody RenameRequest r) {
        return identities.rename(id, tid, identityId, r.label(), CurrentUser.email());
    }

    /** Corrects a misconfigured identity (wrong token path, login URL, field names, ...) in place. */
    @PutMapping("/{identityId}")
    public TestIdentityService.View update(@PathVariable String id, @PathVariable String tid,
                                           @PathVariable String identityId, @Valid @RequestBody UpdateRequest r) {
        return identities.update(id, tid, identityId, r.loginUrl(), r.usernameField(), r.passwordField(),
                r.username(), r.password(), r.tokenPath(), r.sessionType(), r.probeUrl(), r.logoutUrl(),
                r.logoutMethod(), r.otpVerifyUrl(), r.otpField(), r.otpChallengeField(), r.otpChallengeRequestField(),
                CurrentUser.email());
    }

    @DeleteMapping("/{identityId}")
    public ResponseEntity<Void> delete(@PathVariable String id, @PathVariable String tid, @PathVariable String identityId) {
        identities.delete(id, tid, identityId, CurrentUser.email());
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/{identityId}/test-login")
    public TestIdentityService.LoginTestResult testLogin(@PathVariable String id, @PathVariable String tid,
                                                         @PathVariable String identityId) {
        return identities.testLogin(id, tid, identityId, CurrentUser.email());
    }

    /** Finishes a login {@link #testLogin} reported as {@code otpRequired=true}: the code comes from a human
     *  reading it off their own email/SMS/authenticator app right then - this endpoint never generates or
     *  stores one. */
    @PostMapping("/{identityId}/test-login-otp")
    public TestIdentityService.LoginTestResult testLoginOtp(@PathVariable String id, @PathVariable String tid,
                                                            @PathVariable String identityId,
                                                            @Valid @RequestBody OtpLoginRequest r) {
        return identities.testLoginWithOtp(id, tid, identityId, r.otp(), CurrentUser.email());
    }

    /** Phase 1: AUTH-11 (JWT manipulation) and AUTH-12 (logout session reuse). See PENTEST_COVERAGE_PLAN.md. */
    @PostMapping("/{identityId}/auth-checks")
    public LogicTestService.RunResult authChecks(@PathVariable String id, @PathVariable String tid,
                                                 @PathVariable String identityId) {
        return logic.runAuthChecks(id, tid, identityId, CurrentUser.email());
    }

    /** Phase 5 (NET-07): tries well-known default credentials against this identity's login shape. */
    @PostMapping("/{identityId}/default-creds-check")
    public LogicTestService.RunResult defaultCredsCheck(@PathVariable String id, @PathVariable String tid,
                                                        @PathVariable String identityId) {
        return logic.runDefaultCredentialCheck(id, tid, identityId, CurrentUser.email());
    }
}
