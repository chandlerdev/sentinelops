package com.sentinelops.repository;

import com.sentinelops.entity.DiscoveredEndpoint;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface DiscoveredEndpointRepository extends JpaRepository<DiscoveredEndpoint, String> {
    List<DiscoveredEndpoint> findByCrawlIdOrderByDiscoveredAtAsc(String crawlId);

    boolean existsByCrawlIdAndMethodAndUrl(String crawlId, String method, String url);
}
