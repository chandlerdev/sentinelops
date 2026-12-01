package com.sentinelops.dto;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public final class IdEnumProbeDtos {
    private IdEnumProbeDtos() {}

    public record IdEnumProbeRequest(
            @NotBlank @Size(max = 64) String label,
            @NotBlank @Size(max = 512) String urlTemplate,
            @NotBlank String identityId,
            @NotBlank @Size(max = 255) String idPath,
            @Min(1) @Max(10) Integer idRange) {}
}
