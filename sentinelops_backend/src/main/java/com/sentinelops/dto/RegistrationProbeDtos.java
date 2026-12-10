package com.sentinelops.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public final class RegistrationProbeDtos {
    private RegistrationProbeDtos() {}

    public record RegistrationProbeRequest(
            @NotBlank @Size(max = 64) String label,
            @NotBlank @Size(max = 512) String registerUrl,
            @Size(max = 8) String method,
            @NotBlank @Size(max = 2000) String bodyTemplate) {}
}
