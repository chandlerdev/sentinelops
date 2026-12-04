package com.sentinelops.repository;

import com.sentinelops.entity.BusinessFlowRun;
import com.sentinelops.entity.ReconStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface BusinessFlowRunRepository extends JpaRepository<BusinessFlowRun, String> {
    List<BusinessFlowRun> findByRecipeIdOrderByCreatedAtDesc(String recipeId);

    List<BusinessFlowRun> findByRecipeIdAndStatusOrderByCreatedAtDesc(String recipeId, ReconStatus status);

    /** The 5-runs-per-24h cap (see BusinessFlowRunService.start). */
    long countByRecipeIdAndCreatedAtAfter(String recipeId, Instant cutoff);

    Optional<BusinessFlowRun> findFirstByStatusOrderByCreatedAtAsc(ReconStatus status);

    List<BusinessFlowRun> findByStatus(ReconStatus status);

    /** Atomically takes a queued run. Returns 1 if this caller won it, 0 if it was already taken. */
    @Transactional
    @Modifying
    @Query("update BusinessFlowRun r set r.status = com.sentinelops.entity.ReconStatus.RUNNING, r.startedAt = :now "
            + "where r.id = :id and r.status = com.sentinelops.entity.ReconStatus.QUEUED")
    int claim(@Param("id") String id, @Param("now") Instant now);
}
