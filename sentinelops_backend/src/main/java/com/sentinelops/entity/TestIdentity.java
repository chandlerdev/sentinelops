package com.sentinelops.entity;

import jakarta.persistence.*;
import java.time.Instant;

/**
 * A stored test account (e.g. "User A", "Admin") on a target's own login, used by the logic-testing
 * modules (auth/session abuse, IDOR, checkout abuse) to act as that user. The password is encrypted at
 * rest with {@link com.sentinelops.util.SecretBox} and is never returned by the API once stored.
 */
@Entity
@Table(name = "test_identity")
public class TestIdentity {
    @Id
    @Column(length = 36)
    private String id;

    @Column(name = "target_id", nullable = false, length = 36)
    private String targetId;

    @Column(nullable = false, length = 64)
    private String label;

    @Column(name = "login_url", nullable = false, length = 512)
    private String loginUrl;

    @Column(name = "username_field", nullable = false, length = 64)
    private String usernameField = "email";

    @Column(name = "password_field", nullable = false, length = 64)
    private String passwordField = "password";

    @Column(nullable = false, length = 255)
    private String username;

    @Column(name = "enc_password", nullable = false, columnDefinition = "TEXT")
    private String encPassword;

    /** Dot-path to the token in the login response JSON (e.g. "token" or "data.token"). Null when sessionType is COOKIE. */
    @Column(name = "token_path", length = 128)
    private String tokenPath;

    @Enumerated(EnumType.STRING)
    @Column(name = "session_type", nullable = false, length = 16)
    private SessionType sessionType = SessionType.HEADER_BEARER;

    /** GET endpoint that requires authentication. Success (2xx) is how the engine tells a session still works. */
    @Column(name = "probe_url", length = 512)
    private String probeUrl;

    /** Endpoint that ends the session, used by the logout/session-reuse check (Phase 1). */
    @Column(name = "logout_url", length = 512)
    private String logoutUrl;

    @Column(name = "logout_method", nullable = false, length = 8)
    private String logoutMethod = "POST";

    /** Second login step for sites that gate the real session behind an OTP/MFA code. Null (the default)
     *  means this identity's login never needs one - the engine uses the single-step flow as before. */
    @Column(name = "otp_verify_url", length = 512)
    private String otpVerifyUrl;

    /** Field name the OTP code itself is sent under in the step-2 request body (e.g. "otp", "code"). */
    @Column(name = "otp_field", length = 64)
    private String otpField;

    /** Dot-path into step 1's JSON response for a challenge/session value some sites return (e.g.
     *  "data.otpToken") that must be echoed back in step 2. Null when the site has no such value (a
     *  cookie set during step 1 is forwarded to step 2 automatically regardless of this field). */
    @Column(name = "otp_challenge_field", length = 128)
    private String otpChallengeField;

    /** Field name to resend that challenge value under in the step-2 request body. Defaults to the same
     *  name as {@link #otpChallengeField}'s last path segment when left blank. */
    @Column(name = "otp_challenge_req_field", length = 64)
    private String otpChallengeRequestField;

    @Column(name = "created_by", nullable = false)
    private String createdBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    protected TestIdentity() {}

    public TestIdentity(String id, String targetId, String label, String loginUrl, String usernameField,
                        String passwordField, String username, String encPassword, String tokenPath,
                        SessionType sessionType, String probeUrl, String logoutUrl, String logoutMethod,
                        String otpVerifyUrl, String otpField, String otpChallengeField,
                        String otpChallengeRequestField, String createdBy) {
        this.id = id;
        this.targetId = targetId;
        this.label = label;
        this.loginUrl = loginUrl;
        this.usernameField = usernameField;
        this.passwordField = passwordField;
        this.username = username;
        this.encPassword = encPassword;
        this.tokenPath = tokenPath;
        this.sessionType = sessionType;
        this.probeUrl = probeUrl;
        this.logoutUrl = logoutUrl;
        this.logoutMethod = logoutMethod == null || logoutMethod.isBlank() ? "POST" : logoutMethod;
        this.otpVerifyUrl = otpVerifyUrl;
        this.otpField = otpField;
        this.otpChallengeField = otpChallengeField;
        this.otpChallengeRequestField = otpChallengeRequestField;
        this.createdBy = createdBy;
    }

    public String getId() { return id; }
    public String getTargetId() { return targetId; }
    public String getLabel() { return label; }
    public void setLabel(String v) { this.label = v; }
    public String getLoginUrl() { return loginUrl; }
    public void setLoginUrl(String v) { this.loginUrl = v; }
    public String getUsernameField() { return usernameField; }
    public void setUsernameField(String v) { this.usernameField = v; }
    public String getPasswordField() { return passwordField; }
    public void setPasswordField(String v) { this.passwordField = v; }
    public String getUsername() { return username; }
    public void setUsername(String v) { this.username = v; }
    public String getEncPassword() { return encPassword; }
    public void setEncPassword(String v) { this.encPassword = v; }
    public String getTokenPath() { return tokenPath; }
    public void setTokenPath(String v) { this.tokenPath = v; }
    public SessionType getSessionType() { return sessionType; }
    public void setSessionType(SessionType v) { this.sessionType = v; }
    public String getProbeUrl() { return probeUrl; }
    public void setProbeUrl(String v) { this.probeUrl = v; }
    public String getLogoutUrl() { return logoutUrl; }
    public void setLogoutUrl(String v) { this.logoutUrl = v; }
    public String getLogoutMethod() { return logoutMethod; }
    public void setLogoutMethod(String v) { this.logoutMethod = v; }
    public String getOtpVerifyUrl() { return otpVerifyUrl; }
    public void setOtpVerifyUrl(String v) { this.otpVerifyUrl = v; }
    public String getOtpField() { return otpField; }
    public void setOtpField(String v) { this.otpField = v; }
    public String getOtpChallengeField() { return otpChallengeField; }
    public void setOtpChallengeField(String v) { this.otpChallengeField = v; }
    public String getOtpChallengeRequestField() { return otpChallengeRequestField; }
    public void setOtpChallengeRequestField(String v) { this.otpChallengeRequestField = v; }
    public String getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
}
