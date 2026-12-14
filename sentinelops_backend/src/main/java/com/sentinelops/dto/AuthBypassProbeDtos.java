package com.sentinelops.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public final class AuthBypassProbeDtos {
    private AuthBypassProbeDtos() {}

    public record AuthBypassProbeRequest(
            @NotBlank @Size(max = 64) String label,
            @Size(max = 8) String method,
            @NotBlank @Size(max = 512) String url,
            @Size(max = 2000) String bodyTemplate) {}
}
