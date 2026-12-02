package com.sentinelops.entity;

import jakarta.persistence.*;
import java.time.Instant;

/** One page the recon crawl actually visited. */
@Entity
@Table(name = "discovered_page")
public class DiscoveredPage {
    @Id
    @Column(length = 36)
    private String id;

    @Column(name = "crawl_id", nullable = false, length = 36)
    private String crawlId;

    @Column(name = "target_id", nullable = false, length = 36)
    private String targetId;

    @Column(nullable = false, length = 1024)
    private String url;

    @Column(length = 512)
    private String title;

    @Column(name = "forms_count", nullable = false)
    private int formsCount = 0;

    @Column(name = "source_link_from", length = 1024)
    private String sourceLinkFrom;

    @Column(name = "discovered_at", nullable = false)
    private Instant discoveredAt = Instant.now();

    protected DiscoveredPage() {}

    public DiscoveredPage(String id, String crawlId, String targetId, String url, String title,
                          int formsCount, String sourceLinkFrom) {
        this.id = id;
        this.crawlId = crawlId;
        this.targetId = targetId;
        this.url = url;
        this.title = title;
        this.formsCount = formsCount;
        this.sourceLinkFrom = sourceLinkFrom;
    }

    public String getId() { return id; }
    public String getCrawlId() { return crawlId; }
    public String getTargetId() { return targetId; }
    public String getUrl() { return url; }
    public String getTitle() { return title; }
    public int getFormsCount() { return formsCount; }
    public String getSourceLinkFrom() { return sourceLinkFrom; }
    public Instant getDiscoveredAt() { return discoveredAt; }
}
