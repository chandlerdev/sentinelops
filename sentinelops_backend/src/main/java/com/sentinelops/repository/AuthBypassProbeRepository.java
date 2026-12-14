package com.sentinelops.repository;

import com.sentinelops.entity.AuthBypassProbe;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface AuthBypassProbeRepository extends JpaRepository<AuthBypassProbe, String> {
    List<AuthBypassProbe> findByTargetIdOrderByCreatedAtAsc(String targetId);
}
