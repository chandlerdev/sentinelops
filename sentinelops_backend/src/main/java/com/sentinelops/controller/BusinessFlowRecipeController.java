package com.sentinelops.controller;

import com.sentinelops.dto.BusinessFlowDtos.RecipeRequest;
import com.sentinelops.service.BusinessFlowRecipeService;
import com.sentinelops.util.CurrentUser;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/** Guided Business Flow recipes: tester-authored, ordered UI steps replayed by a Playwright runner. */
@RestController
@RequestMapping("/api/engagements/{id}/targets/{tid}/business-flows")
public class BusinessFlowRecipeController {

    private final BusinessFlowRecipeService recipes;

    public BusinessFlowRecipeController(BusinessFlowRecipeService recipes) {
        this.recipes = recipes;
    }

    @GetMapping
    public List<BusinessFlowRecipeService.View> list(@PathVariable String id, @PathVariable String tid) {
        return recipes.list(id, tid);
    }

    @PostMapping
    public ResponseEntity<BusinessFlowRecipeService.View> create(@PathVariable String id, @PathVariable String tid,
                                                                  @Valid @RequestBody RecipeRequest r) {
        var v = recipes.create(id, tid, r.label(), r.stepsJson(), r.orderIdPath(), CurrentUser.email());
        return ResponseEntity.status(201).body(v);
    }

    @PutMapping("/{recipeId}")
    public BusinessFlowRecipeService.View update(@PathVariable String id, @PathVariable String tid,
                                                 @PathVariable String recipeId, @Valid @RequestBody RecipeRequest r) {
        return recipes.update(id, tid, recipeId, r.label(), r.stepsJson(), r.orderIdPath(), CurrentUser.email());
    }

    @DeleteMapping("/{recipeId}")
    public ResponseEntity<Void> delete(@PathVariable String id, @PathVariable String tid, @PathVariable String recipeId) {
        recipes.delete(id, tid, recipeId, CurrentUser.email());
        return ResponseEntity.noContent().build();
    }
}
