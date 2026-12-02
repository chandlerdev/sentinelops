package com.sentinelops.service;

import com.sentinelops.entity.DiscoveredEndpoint;
import com.sentinelops.entity.IdorStatus;
import com.sentinelops.exception.NotFoundException;
import com.sentinelops.repository.DiscoveredEndpointRepository;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Set;

/**
 * Target-wide, deduplicated API inventory built from recon-discovered endpoints (one row per
 * target+method+url, kept current by {@link ReconWorker} on every crawl). Also the bridge from a
 * resource-based endpoint to a pre-filled IDOR probe: it reuses {@link IdorProbeService#create} as-is
 * rather than re-implementing probe creation or execution.
 */
@Service
public class EndpointInventoryService {

    private static final Set<String> AUTO_SUGGEST_METHODS = Set.of("GET");

    public record View(String id, String method, String url, String pathParams, String queryParams,
                       String requestBodySchema, Integer responseStatus, String contentType, String responseSchema,
                       boolean authIndicator, boolean resourceBased, boolean stateChanging, String ownerIdentityId,
                       IdorStatus idorStatus, String callingPage, Instant discoveredAt) {
        static View from(DiscoveredEndpoint e) {
            return new View(e.getId(), e.getMethod(), e.getUrl(), e.getPathParams(), e.getQueryParams(),
                    e.getRequestBodySchema(), e.getResponseStatus(), e.getContentType(), e.getResponseSchema(),
                    e.isAuthIndicator(), e.isResourceBased(), e.isStateChanging(), e.getOwnerIdentityId(),
                    e.getIdorStatus(), e.getCallingPage(), e.getDiscoveredAt());
        }
    }

    public record SuggestIdorProbeResult(String probeId, String urlTemplate, String resourceIdA, String identityAId) {}

    private final DiscoveredEndpointRepository endpoints;
    private final TestIdentityService identityLookup;
    private final IdorProbeService idorProbes;
    private final AuditService audit;

    public EndpointInventoryService(DiscoveredEndpointRepository endpoints, TestIdentityService identityLookup,
                                    IdorProbeService idorProbes, AuditService audit) {
        this.endpoints = endpoints;
        this.identityLookup = identityLookup;
        this.idorProbes = idorProbes;
        this.audit = audit;
    }

    @Transactional(readOnly = true)
    public List<View> list(String engagementId, String targetId) {
        identityLookup.target(engagementId, targetId); // 404s + enforces engagement access
        return endpoints.findByTargetIdOrderByDiscoveredAtDesc(targetId).stream().map(View::from).toList();
    }

    private DiscoveredEndpoint endpoint(String targetId, String endpointId) {
        DiscoveredEndpoint e = endpoints.findById(endpointId)
                .orElseThrow(() -> new NotFoundException("Discovered endpoint not found"));
        if (!e.getTargetId().equals(targetId)) throw new NotFoundException("Discovered endpoint not found");
        return e;
    }

    /**
     * Pre-fills and creates a new IDOR probe from a resource-based endpoint: identity A = the identity this
     * endpoint was actually observed under, resource id A = the id it was observed with. The tester must
     * still supply identity B and B's own resource id — there is no way to know those from one endpoint's
     * own traffic alone (see Task 3: ownership/authorization context is required, never inferred both ways
     * from a single observation).
     */
    @PreAuthorize("hasAnyRole('TESTER','MANAGER','ADMIN')")
    @Transactional
    public SuggestIdorProbeResult suggestIdorProbe(String engagementId, String targetId, String endpointId,
                                                   String identityBId, String resourceIdB, String actor) {
        identityLookup.target(engagementId, targetId);
        DiscoveredEndpoint e = endpoint(targetId, endpointId);

        if (!e.isResourceBased()) {
            throw new IllegalArgumentException("This endpoint was not classified as resource-based (no authenticated, "
                    + "id-shaped path segment was observed for it), so it cannot be suggested for an IDOR probe. An "
                    + "endpoint scoped purely by session/token with no id in its URL (e.g. a \"my cart\" or \"my "
                    + "profile\" endpoint) cannot be IDOR-tested by swapping a URL id.");
        }
        if (e.getOwnerIdentityId() == null) {
            throw new IllegalArgumentException("No test identity is recorded as having observed this endpoint while "
                    + "authenticated; re-run an authenticated recon crawl with a stored identity first.");
        }
        if (!AUTO_SUGGEST_METHODS.contains(e.getMethod())) {
            throw new IllegalArgumentException("Only GET endpoints can be auto-suggested as an IDOR probe right now "
                    + "(a write check needs a request body, which recon never stores). Create a " + e.getMethod()
                    + " IDOR probe manually from the IDOR panel if you want to test writes.");
        }
        if (identityBId == null || identityBId.isBlank() || resourceIdB == null || resourceIdB.isBlank()) {
            throw new IllegalArgumentException("Pick the second test identity and their own resource id to cross-check against.");
        }

        String idA = extractIdSegment(e);
        if (idA == null) {
            throw new IllegalArgumentException("Could not determine the resource id this endpoint was observed with.");
        }
        String template = buildUrlTemplate(e.getUrl(), idA);
        if (template == null) {
            throw new IllegalArgumentException("Could not safely build a URL template with exactly one \"{id}\" "
                    + "placeholder from " + e.getUrl() + "; create the IDOR probe manually instead.");
        }

        String label = "Auto-" + e.getMethod() + "-" + e.getId().substring(0, Math.min(8, e.getId().length()));
        var probe = idorProbes.create(engagementId, targetId, label, template, e.getMethod(), null,
                e.getOwnerIdentityId(), idA, identityBId, resourceIdB, actor);

        e.setIdorStatus(IdorStatus.PENDING);
        endpoints.save(e);
        audit.record(actor, "inventory.idor_probe_suggested", "Target", targetId,
                "endpoint=" + e.getId() + " probe=" + probe.id());
        return new SuggestIdorProbeResult(probe.id(), template, idA, e.getOwnerIdentityId());
    }

    private static String extractIdSegment(DiscoveredEndpoint e) {
        if (e.getPathParams() == null) return null; // stored as "id=<value>" by EndpointClassifier
        int eq = e.getPathParams().indexOf('=');
        return eq < 0 ? null : e.getPathParams().substring(eq + 1).trim();
    }

    /** Replaces exactly one occurrence of the id segment (as its own path segment) with "{id}". */
    private static String buildUrlTemplate(String url, String idSegment) {
        String withSlash = "/" + idSegment;
        if (countOccurrences(url, withSlash) != 1) return null;
        String template = url.replace(withSlash, "/{id}");
        return countOccurrences(template, "{id}") == 1 ? template : null;
    }

    private static int countOccurrences(String haystack, String needle) {
        int count = 0, idx = 0;
        while ((idx = haystack.indexOf(needle, idx)) != -1) { count++; idx += needle.length(); }
        return count;
    }
}
