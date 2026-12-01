package com.sentinelops.repository;

import com.sentinelops.entity.IdEnumProbe;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface IdEnumProbeRepository extends JpaRepository<IdEnumProbe, String> {
    List<IdEnumProbe> findByTargetIdOrderByCreatedAtAsc(String targetId);
}
