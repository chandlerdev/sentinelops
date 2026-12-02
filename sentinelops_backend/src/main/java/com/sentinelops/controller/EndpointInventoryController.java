package com.sentinelops.controller;

import com.sentinelops.service.EndpointInventoryService;
import com.sentinelops.util.CurrentUser;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/**
 * API Inventory panel: a target-wide, deduplicated view of recon-discovered endpoints, and the bridge
 * from a resource-based endpoint to a pre-filled IDOR probe. See {@link EndpointInventoryService}.
 */
@RestController
@RequestMapping("/api/engagements/{id}/targets/{tid}/discovered-endpoints")
public class EndpointInventoryController {

    public record SuggestIdorProbeRequest(@NotBlank String identityBId, @NotBlank String resourceIdB) {}

    private final EndpointInventoryService inventory;

    public EndpointInventoryController(EndpointInventoryService inventory) {
        this.inventory = inventory;
    }

    @GetMapping
    public List<EndpointInventoryService.View> list(@PathVariable String id, @PathVariable String tid) {
        return inventory.list(id, tid);
    }

    @PostMapping("/{endpointId}/suggest-idor-probe")
    public EndpointInventoryService.SuggestIdorProbeResult suggestIdorProbe(
            @PathVariable String id, @PathVariable String tid, @PathVariable String endpointId,
            @Valid @RequestBody SuggestIdorProbeRequest r) {
        return inventory.suggestIdorProbe(id, tid, endpointId, r.identityBId(), r.resourceIdB(), CurrentUser.email());
    }
}
