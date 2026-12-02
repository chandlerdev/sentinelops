package com.sentinelops.repository;

import com.sentinelops.entity.DiscoveredEndpoint;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface DiscoveredEndpointRepository extends JpaRepository<DiscoveredEndpoint, String> {
    List<DiscoveredEndpoint> findByCrawlIdOrderByDiscoveredAtAsc(String crawlId);

    boolean existsByCrawlIdAndMethodAndUrl(String crawlId, String method, String url);

    /** The dedup key for the target-wide inventory: one row per (target, method, url); see ReconWorker. */
    Optional<DiscoveredEndpoint> findFirstByTargetIdAndMethodAndUrl(String targetId, String method, String url);

    List<DiscoveredEndpoint> findByTargetIdOrderByDiscoveredAtDesc(String targetId);
}
