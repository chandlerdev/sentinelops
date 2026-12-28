package com.sentinelops.dto;

import com.sentinelops.entity.SessionType;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public final class TestIdentityDtos {
    private TestIdentityDtos() {}

    public record TestIdentityRequest(
            @NotBlank @Size(max = 64) String label,
            @NotBlank @Size(max = 512) String loginUrl,
            @Size(max = 64) String usernameField,
            @Size(max = 64) String passwordField,
            @NotBlank @Size(max = 255) String username,
            @NotBlank @Size(max = 500) String password,
            @Size(max = 128) String tokenPath,
            SessionType sessionType,
            @Size(max = 512) String probeUrl,
            @Size(max = 512) String logoutUrl,
            @Size(max = 8) String logoutMethod,
            @Size(max = 512) String otpVerifyUrl,
            @Size(max = 64) String otpField,
            @Size(max = 128) String otpChallengeField,
            @Size(max = 64) String otpChallengeRequestField) {}

    public record RenameRequest(@NotBlank @Size(max = 64) String label) {}

    /** Like {@link TestIdentityRequest} but password is optional: blank keeps the currently stored one. */
    public record UpdateRequest(
            @NotBlank @Size(max = 512) String loginUrl,
            @Size(max = 64) String usernameField,
            @Size(max = 64) String passwordField,
            @NotBlank @Size(max = 255) String username,
            @Size(max = 500) String password,
            @Size(max = 128) String tokenPath,
            SessionType sessionType,
            @Size(max = 512) String probeUrl,
            @Size(max = 512) String logoutUrl,
            @Size(max = 8) String logoutMethod,
            @Size(max = 512) String otpVerifyUrl,
            @Size(max = 64) String otpField,
            @Size(max = 128) String otpChallengeField,
            @Size(max = 64) String otpChallengeRequestField) {}

    /** The OTP code a human just read off their email/SMS/authenticator app. */
    public record OtpLoginRequest(@NotBlank @Size(max = 32) String otp) {}
}
