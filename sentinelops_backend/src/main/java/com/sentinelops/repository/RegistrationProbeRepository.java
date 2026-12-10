package com.sentinelops.repository;

import com.sentinelops.entity.RegistrationProbe;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface RegistrationProbeRepository extends JpaRepository<RegistrationProbe, String> {
    List<RegistrationProbe> findByTargetIdOrderByCreatedAtAsc(String targetId);
}
