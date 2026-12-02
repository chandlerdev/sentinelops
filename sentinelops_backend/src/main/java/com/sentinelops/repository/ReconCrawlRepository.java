package com.sentinelops.repository;

import com.sentinelops.entity.ReconCrawl;
import com.sentinelops.entity.ReconStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface ReconCrawlRepository extends JpaRepository<ReconCrawl, String> {
    List<ReconCrawl> findByTargetIdOrderByCreatedAtDesc(String targetId);

    Optional<ReconCrawl> findFirstByStatusOrderByCreatedAtAsc(ReconStatus status);

    List<ReconCrawl> findByStatus(ReconStatus status);

    /** Atomically takes a queued crawl. Returns 1 if this caller won it, 0 if it was already taken. */
    @Transactional
    @Modifying
    @Query("update ReconCrawl r set r.status = com.sentinelops.entity.ReconStatus.RUNNING, r.startedAt = :now "
            + "where r.id = :id and r.status = com.sentinelops.entity.ReconStatus.QUEUED")
    int claim(@Param("id") String id, @Param("now") Instant now);
}
