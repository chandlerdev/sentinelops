package com.sentinelops.repository;

import com.sentinelops.entity.ErrorDisclosureProbe;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface ErrorDisclosureProbeRepository extends JpaRepository<ErrorDisclosureProbe, String> {
    List<ErrorDisclosureProbe> findByTargetIdOrderByCreatedAtAsc(String targetId);
}
