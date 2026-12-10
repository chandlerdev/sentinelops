package com.sentinelops.repository;

import com.sentinelops.entity.PrivEscProbe;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface PrivEscProbeRepository extends JpaRepository<PrivEscProbe, String> {
    List<PrivEscProbe> findByTargetIdOrderByCreatedAtAsc(String targetId);
}
