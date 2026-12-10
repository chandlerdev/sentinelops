package com.sentinelops.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public final class PrivEscProbeDtos {
    private PrivEscProbeDtos() {}

    public record PrivEscProbeRequest(
            @NotBlank @Size(max = 64) String label,
            @NotBlank String identityId,
            @NotBlank @Size(max = 8) String method,
            @NotBlank @Size(max = 512) String url,
            @Size(max = 2000) String bodyTemplate) {}
}
