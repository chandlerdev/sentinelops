package com.sentinelops.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public final class IdorProbeDtos {
    private IdorProbeDtos() {}

    public record IdorProbeRequest(
            @NotBlank @Size(max = 64) String label,
            @NotBlank @Size(max = 512) String urlTemplate,
            String method,
            @Size(max = 4000) String bodyTemplate,
            @NotBlank String identityAId,
            @NotBlank @Size(max = 128) String resourceIdA,
            @NotBlank String identityBId,
            @NotBlank @Size(max = 128) String resourceIdB) {}
}
