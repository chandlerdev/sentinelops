package com.sentinelops.repository;

import com.sentinelops.entity.OtpProbe;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface OtpProbeRepository extends JpaRepository<OtpProbe, String> {
    List<OtpProbe> findByTargetIdOrderByCreatedAtAsc(String targetId);
}
