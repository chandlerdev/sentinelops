package com.sentinelops.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public final class ErrorDisclosureProbeDtos {
    private ErrorDisclosureProbeDtos() {}

    public record ErrorDisclosureProbeRequest(
            @NotBlank @Size(max = 64) String label,
            @Size(max = 8) String method,
            @NotBlank @Size(max = 512) String url) {}
}
