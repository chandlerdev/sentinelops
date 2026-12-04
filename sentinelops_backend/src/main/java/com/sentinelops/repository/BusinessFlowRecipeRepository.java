package com.sentinelops.repository;

import com.sentinelops.entity.BusinessFlowRecipe;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface BusinessFlowRecipeRepository extends JpaRepository<BusinessFlowRecipe, String> {
    List<BusinessFlowRecipe> findByTargetIdOrderByCreatedAtAsc(String targetId);
}
