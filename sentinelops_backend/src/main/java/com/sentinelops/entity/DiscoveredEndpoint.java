package com.sentinelops.entity;

import jakarta.persistence.*;
import java.time.Instant;

/**
 * One API-looking request (XHR/fetch, or a JSON response) the recon crawl observed while the browser
 * navigated the target. Only header/field NAMES and a response status/content-type are kept — never any
 * header or body VALUE, so a token or secret the page sent can never land in this table.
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
    public String getTargetId() { return targetId; }
    public String getMethod() { return method; }
    public String getUrl() { return url; }
    public String getHeadersSummary() { return headersSummary; }
    public String getQueryParams() { return queryParams; }
    public String getRequestBodySchema() { return requestBodySchema; }
    public Integer getResponseStatus() { return responseStatus; }
    public String getContentType() { return contentType; }
    public String getResponseSchema() { return responseSchema; }
    public boolean isAuthIndicator() { return authIndicator; }
    public String getCallingPage() { return callingPage; }
    public Instant getDiscoveredAt() { return discoveredAt; }
}
