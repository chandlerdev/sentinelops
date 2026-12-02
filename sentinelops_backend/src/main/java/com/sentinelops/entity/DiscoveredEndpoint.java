package com.sentinelops.entity;

import jakarta.persistence.*;
import java.time.Instant;

/**
 * One API-looking request (XHR/fetch, or a JSON response) the recon crawl observed while the browser
 * navigated the target. Only header/field NAMES and a response status/content-type are kept — never any
 * header or body VALUE, so a token or secret the page sent can never land in this table.
 *
 * <p>One row per (target, method, url): a re-crawl updates the existing row (see ReconWorker) instead of
 * inserting a duplicate, so this table doubles as the target's deduplicated API inventory.
 */
@Entity
@Table(name = "discovered_endpoint")
public class DiscoveredEndpoint {
    @Id
    @Column(length = 36)
    private String id;

    @Column(name = "crawl_id", nullable = false, length = 36)
    private String crawlId;

    @Column(name = "target_id", nullable = false, length = 36)
    private String targetId;

    @Column(nullable = false, length = 8)
    private String method;

    @Column(nullable = false, length = 1024)
    private String url;

    @Column(name = "headers_summary", columnDefinition = "TEXT")
    private String headersSummary;

    @Column(name = "query_params", columnDefinition = "TEXT")
    private String queryParams;

    /** Short "name=value" summary of the id-shaped path segment this endpoint was observed with, if any. */
    @Column(name = "path_params", columnDefinition = "TEXT")
    private String pathParams;

    @Column(name = "request_body_schema", columnDefinition = "TEXT")
    private String requestBodySchema;

    @Column(name = "response_status")
    private Integer responseStatus;

    @Column(name = "content_type", length = 128)
    private String contentType;

    @Column(name = "response_schema", columnDefinition = "TEXT")
    private String responseSchema;

    @Column(name = "auth_indicator", nullable = false)
    private boolean authIndicator = false;

    /** True only for an authenticated call whose URL has a real id-shaped path segment (see EndpointClassifier).
     *  Never set from a bare numeric segment alone — an unauthenticated numeric path is not enough. */
    @Column(name = "is_resource_based", nullable = false)
    private boolean resourceBased = false;

    @Column(name = "state_changing", nullable = false)
    private boolean stateChanging = false;

    /** The test identity whose authenticated session this endpoint was last observed under, if any. */
    @Column(name = "owner_identity_id", length = 36)
    private String ownerIdentityId;

    @Enumerated(EnumType.STRING)
    @Column(name = "idor_status", nullable = false, length = 16)
    private IdorStatus idorStatus = IdorStatus.UNTESTED;

    @Column(name = "calling_page", length = 1024)
    private String callingPage;

    @Column(name = "discovered_at", nullable = false)
    private Instant discoveredAt = Instant.now();

    protected DiscoveredEndpoint() {}

    public DiscoveredEndpoint(String id, String crawlId, String targetId, String method, String url,
                              String headersSummary, String queryParams, String requestBodySchema,
                              Integer responseStatus, String contentType, String responseSchema,
                              boolean authIndicator, String callingPage) {
        this.id = id;
        this.crawlId = crawlId;
        this.targetId = targetId;
        this.method = method;
        this.url = url;
        this.headersSummary = headersSummary;
        this.queryParams = queryParams;
        this.requestBodySchema = requestBodySchema;
        this.responseStatus = responseStatus;
        this.contentType = contentType;
        this.responseSchema = responseSchema;
        this.authIndicator = authIndicator;
        this.callingPage = callingPage;
    }

    public String getId() { return id; }
    public String getCrawlId() { return crawlId; }
    public void setCrawlId(String v) { this.crawlId = v; }
    public String getTargetId() { return targetId; }
    public String getMethod() { return method; }
    public String getUrl() { return url; }
    public String getHeadersSummary() { return headersSummary; }
    public void setHeadersSummary(String v) { this.headersSummary = v; }
    public String getQueryParams() { return queryParams; }
    public void setQueryParams(String v) { this.queryParams = v; }
    public String getPathParams() { return pathParams; }
    public void setPathParams(String v) { this.pathParams = v; }
    public String getRequestBodySchema() { return requestBodySchema; }
    public void setRequestBodySchema(String v) { this.requestBodySchema = v; }
    public Integer getResponseStatus() { return responseStatus; }
    public void setResponseStatus(Integer v) { this.responseStatus = v; }
    public String getContentType() { return contentType; }
    public void setContentType(String v) { this.contentType = v; }
    public String getResponseSchema() { return responseSchema; }
    public void setResponseSchema(String v) { this.responseSchema = v; }
    public boolean isAuthIndicator() { return authIndicator; }
    public void setAuthIndicator(boolean v) { this.authIndicator = v; }
    public boolean isResourceBased() { return resourceBased; }
    public void setResourceBased(boolean v) { this.resourceBased = v; }
    public boolean isStateChanging() { return stateChanging; }
    public void setStateChanging(boolean v) { this.stateChanging = v; }
    public String getOwnerIdentityId() { return ownerIdentityId; }
    public void setOwnerIdentityId(String v) { this.ownerIdentityId = v; }
    public IdorStatus getIdorStatus() { return idorStatus; }
    public void setIdorStatus(IdorStatus v) { this.idorStatus = v; }
    public String getCallingPage() { return callingPage; }
    public void setCallingPage(String v) { this.callingPage = v; }
    public Instant getDiscoveredAt() { return discoveredAt; }
    public void setDiscoveredAt(Instant v) { this.discoveredAt = v; }
}
