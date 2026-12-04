package com.sentinelops.service.logic;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Validates a Guided Business Flow recipe's {@code stepsJson} (see BusinessFlowRecipeService): an
 * ordered JSON array of {@code click}/{@code fill}/{@code waitForURL} steps. Pure and Playwright-free, so
 * it is unit-testable without a browser - the actual replay happens in FlowRunnerMain (recon-runner
 * module), which trusts a recipe validated here.
 */
@Component
public class FlowStepValidator {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Set<String> ACTIONS = Set.of("click", "fill", "waitForURL");
    private static final int MAX_STEPS = 40;
    private static final int MAX_TEXT = 500;

    public record Step(String action, String selector, String value, String pattern) {}

    public List<Step> parseAndValidate(String stepsJson) {
        if (stepsJson == null || stepsJson.isBlank()) {
            throw new IllegalArgumentException("At least one step is required.");
        }
        JsonNode root;
        try {
            root = JSON.readTree(stepsJson);
        } catch (Exception ex) {
            throw new IllegalArgumentException("Steps must be valid JSON.");
        }
        if (!root.isArray() || root.isEmpty()) {
            throw new IllegalArgumentException("Steps must be a non-empty JSON array.");
        }
        if (root.size() > MAX_STEPS) {
            throw new IllegalArgumentException("A recipe may have at most " + MAX_STEPS + " steps.");
        }

        List<Step> out = new ArrayList<>();
        int i = 0;
        for (JsonNode node : root) {
            i++;
            if (!node.isObject()) throw new IllegalArgumentException("Step " + i + " must be a JSON object.");
            String action = node.path("action").asText("");
            if (!ACTIONS.contains(action)) {
                throw new IllegalArgumentException("Step " + i + ": action must be one of click, fill, waitForURL.");
            }
            String selector = textOrNull(node, "selector");
            String value = textOrNull(node, "value");
            String pattern = textOrNull(node, "pattern");

            if (("click".equals(action) || "fill".equals(action))) {
                if (selector == null || selector.isBlank()) {
                    throw new IllegalArgumentException("Step " + i + " (" + action + "): selector is required.");
                }
                if (selector.length() > MAX_TEXT) {
                    throw new IllegalArgumentException("Step " + i + ": selector is too long.");
                }
            }
            if ("fill".equals(action) && value == null) {
                throw new IllegalArgumentException("Step " + i + " (fill): value is required.");
            }
            if (value != null && value.length() > MAX_TEXT) {
                throw new IllegalArgumentException("Step " + i + ": value is too long.");
            }
            if ("waitForURL".equals(action)) {
                if (pattern == null || pattern.isBlank()) {
                    throw new IllegalArgumentException("Step " + i + " (waitForURL): pattern is required.");
                }
                if (pattern.length() > MAX_TEXT) {
                    throw new IllegalArgumentException("Step " + i + ": pattern is too long.");
                }
            }
            out.add(new Step(action, selector, value, pattern));
        }
        return out;
    }

    /**
     * Audit-safe summary: step INDEX and ACTION type only — never a selector, pattern or (especially) a
     * "value", since a tester-provided value may be a test secret (e.g. a test-card number) that must
     * never land in the audit log outside the recipe's own {@code stepsJson} column.
     */
    public static String redactedSummary(List<Step> steps) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < steps.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(i + 1).append(':').append(steps.get(i).action());
        }
        return sb.toString();
    }

    private static String textOrNull(JsonNode node, String field) {
        JsonNode v = node.path(field);
        return v.isMissingNode() || v.isNull() ? null : v.asText(null);
    }
}
