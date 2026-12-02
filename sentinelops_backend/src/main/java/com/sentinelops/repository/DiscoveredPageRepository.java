package com.sentinelops.repository;

import com.sentinelops.entity.DiscoveredPage;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface DiscoveredPageRepository extends JpaRepository<DiscoveredPage, String> {
    List<DiscoveredPage> findByCrawlIdOrderByDiscoveredAtAsc(String crawlId);

    boolean existsByCrawlIdAndUrl(String crawlId, String url);
}
