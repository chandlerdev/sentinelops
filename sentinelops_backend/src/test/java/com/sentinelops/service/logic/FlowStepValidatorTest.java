package com.sentinelops.service.logic;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class FlowStepValidatorTest {

    private final FlowStepValidator validator = new FlowStepValidator();

    @Test
    void acceptsAWellFormedRecipe() {
        String json = "[{\"action\":\"click\",\"selector\":\"text=Add to Cart\"},"
                + "{\"action\":\"click\",\"selector\":\"text=Checkout\"},"
                + "{\"action\":\"fill\",\"selector\":\"#card-number\",\"value\":\"4242424242424242\"},"
                + "{\"action\":\"waitForURL\",\"pattern\":\"**/order-confirmation**\"}]";
        var steps = validator.parseAndValidate(json);
        assertEquals(4, steps.size());
        assertEquals("click", steps.get(0).action());
        assertEquals("fill", steps.get(2).action());
        assertEquals("4242424242424242", steps.get(2).value());
    }

    @Test
    void rejectsBlankOrNonArrayInput() {
        assertThrows(IllegalArgumentException.class, () -> validator.parseAndValidate(null));
        assertThrows(IllegalArgumentException.class, () -> validator.parseAndValidate(""));
        assertThrows(IllegalArgumentException.class, () -> validator.parseAndValidate("{}"));
        assertThrows(IllegalArgumentException.class, () -> validator.parseAndValidate("[]"));
        assertThrows(IllegalArgumentException.class, () -> validator.parseAndValidate("not json"));
    }

    @Test
    void rejectsAnUnknownAction() {
        assertThrows(IllegalArgumentException.class,
                () -> validator.parseAndValidate("[{\"action\":\"submit\",\"selector\":\"#form\"}]"));
    }

    @Test
    void clickAndFillRequireASelector() {
        assertThrows(IllegalArgumentException.class, () -> validator.parseAndValidate("[{\"action\":\"click\"}]"));
        assertThrows(IllegalArgumentException.class,
                () -> validator.parseAndValidate("[{\"action\":\"fill\",\"value\":\"x\"}]"));
    }

    @Test
    void fillRequiresAValue() {
        assertThrows(IllegalArgumentException.class,
                () -> validator.parseAndValidate("[{\"action\":\"fill\",\"selector\":\"#x\"}]"));
    }

    @Test
    void waitForUrlRequiresAPattern() {
        assertThrows(IllegalArgumentException.class, () -> validator.parseAndValidate("[{\"action\":\"waitForURL\"}]"));
    }

    @Test
    void redactedSummaryNeverIncludesTheValue() {
        String json = "[{\"action\":\"fill\",\"selector\":\"#card-number\",\"value\":\"4242424242424242\"}]";
        var steps = validator.parseAndValidate(json);
        String summary = FlowStepValidator.redactedSummary(steps);
        assertFalse(summary.contains("4242424242424242"));
        assertFalse(summary.contains("card-number"));
        assertEquals("1:fill", summary);
    }

    @Test
    void rejectsMoreThanTheStepCap() {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < 41; i++) {
            if (i > 0) sb.append(',');
            sb.append("{\"action\":\"click\",\"selector\":\"#s").append(i).append("\"}");
        }
        sb.append(']');
        assertThrows(IllegalArgumentException.class, () -> validator.parseAndValidate(sb.toString()));
    }
}
