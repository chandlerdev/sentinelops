package com.sentinelops.dto;

import com.sentinelops.entity.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.List;

public final class TargetDtos {
    private TargetDtos() {}

    public record TargetRequest(
            @NotBlank @Size(max = 255) String value,
            @Size(max = 512) String baseUrl,
            @Size(max = 255) String label,
            Technology technology,
            boolean lab,
            boolean sharedHostException) {}

    public record TargetView(String id, String engagementId, TargetKind kind, String value, String baseUrl,
                             String label, Technology technology, boolean lab, boolean sharedHostException,
                             Instant createdAt, String openApiUrl) {
        public static TargetView from(Target t) {
            return new TargetView(t.getId(), t.getEngagementId(), t.getKind(), t.getValue(), t.getBaseUrl(),
                    t.getLabel(), t.getTechnology(), t.isLab(), t.isSharedHostException(), t.getCreatedAt(),
                    t.getOpenApiUrl());
        }
    }

    public record GateCheckRequest(@NotNull ScanCategory category, @NotNull ScanMode mode) {}

    public record GateCheckView(boolean allowed, String reason, List<String> resolvedAddresses, ScanMode effectiveMode) {}
}
