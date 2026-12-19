package com.sentinelops.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public final class WebAttackProbeDtos {
    private WebAttackProbeDtos() {}

    public record WebAttackProbeRequest(
            @NotBlank @Size(max = 64) String label,
            @NotBlank @Size(max = 32) String checkType,
            @NotBlank @Size(max = 512) String url,
            @Size(max = 8) String httpMethod,
            @Size(max = 4000) String bodyTemplate,
            @Size(max = 128) String targetField,
            @Size(max = 16) String targetLocation,
            @Size(max = 1024) String probeValue) {}
}
