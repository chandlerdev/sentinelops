package com.sentinelops.repository;

import com.sentinelops.entity.WebAttackProbe;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface WebAttackProbeRepository extends JpaRepository<WebAttackProbe, String> {
    List<WebAttackProbe> findByTargetIdOrderByCreatedAtAsc(String targetId);
}
