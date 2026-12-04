package com.sentinelops.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public final class BusinessFlowDtos {
    private BusinessFlowDtos() {}

    public record RecipeRequest(
            @NotBlank @Size(max = 64) String label,
            @NotBlank @Size(max = 8000) String stepsJson,
            @Size(max = 128) String orderIdPath) {}

    public record RunRequest(@NotBlank String identityId) {}
}
