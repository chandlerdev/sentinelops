package com.sentinelops.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public final class OtpProbeDtos {
    private OtpProbeDtos() {}

    public record OtpProbeRequest(
            @NotBlank @Size(max = 64) String label,
            @Size(max = 512) String sendOtpUrl,
            String sendOtpMethod,
            @Size(max = 4000) String sendOtpBodyTemplate,
            @NotBlank @Size(max = 512) String verifyOtpUrl,
            String verifyOtpMethod,
            @NotBlank @Size(max = 4000) String verifyOtpBodyTemplate,
            Integer expiryWaitSeconds) {}
}
