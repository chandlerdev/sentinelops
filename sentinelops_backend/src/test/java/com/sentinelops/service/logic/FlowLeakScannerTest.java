package com.sentinelops.service.logic;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class FlowLeakScannerTest {

    private final FlowLeakScanner scanner = new FlowLeakScanner();

    @Test
    void cleanResponsesProduceNoFindings() {
        var exchanges = List.of(
                new FlowLeakScanner.CapturedExchange(-1, "POST", "https://app.example.com/api/login",
                        200, "{\"token\":\"abc123\"}"),
                new FlowLeakScanner.CapturedExchange(2, "GET", "https://app.example.com/api/orders/501",
                        200, "{\"id\":\"501\",\"total\":42.5,\"status\":\"CONFIRMED\"}"));

        assertTrue(scanner.scanRawSecrets(exchanges).isEmpty());
        assertTrue(scanner.scanCrossIdentityLeak(exchanges, "User A", "a@example.com", "User B", "b@example.com").isEmpty());
    }

    @Test
    void aRawLuhnValidCardNumberInAResponseIsFlaggedAsCritical() {
        // 4242424242424242 is a well-known Luhn-valid test PAN.
        var exchanges = List.of(new FlowLeakScanner.CapturedExchange(3, "POST",
                "https://app.example.com/api/checkout/confirm", 200,
                "{\"order\":{\"id\":\"901\"},\"payment\":{\"cardNumber\":\"4242424242424242\"}}"));

        var results = scanner.scanRawSecrets(exchanges);
        assertEquals(1, results.size());
        assertEquals(FlowLeakScanner.LeakType.RAW_CARD_NUMBER, results.get(0).type());
        assertFalse(results.get(0).description().contains("4242424242424242"), "the raw matched value must never appear in the description");
        assertTrue(results.get(0).description().contains("Hash:"));
    }

    @Test
    void aNonLuhnValidDigitRunIsNotFlaggedAsACardNumber() {
        var exchanges = List.of(new FlowLeakScanner.CapturedExchange(1, "GET",
                "https://app.example.com/api/orders/123456789012345", 200,
                "{\"orderReference\":\"123456789012345\"}")); // 15 digits, but not Luhn-valid

        assertTrue(scanner.scanRawSecrets(exchanges).isEmpty());
    }

    @Test
    void aCvvFieldEchoedBackIsFlagged() {
        var exchanges = List.of(new FlowLeakScanner.CapturedExchange(3, "POST",
                "https://app.example.com/api/checkout/confirm", 200,
                "{\"payment\":{\"cardNumberMasked\":\"**** 4242\",\"cvv\":\"123\"}}"));

        var results = scanner.scanRawSecrets(exchanges);
        assertEquals(1, results.size());
        assertEquals(FlowLeakScanner.LeakType.RAW_CVV, results.get(0).type());
        assertFalse(results.get(0).description().contains("123"));
    }

    @Test
    void anotherIdentitysEmailAppearingUnderThisSessionIsFlaggedAsCrossIdentityLeak() {
        var exchanges = List.of(new FlowLeakScanner.CapturedExchange(4, "GET",
                "https://app.example.com/api/orders/501", 200,
                "{\"id\":\"501\",\"customer\":{\"email\":\"victim@example.com\"}}"));

        var results = scanner.scanCrossIdentityLeak(exchanges, "User A", "attacker@example.com",
                "User B", "victim@example.com");
        assertEquals(1, results.size());
        assertEquals(FlowLeakScanner.LeakType.CROSS_IDENTITY_LEAK, results.get(0).type());
        assertFalse(results.get(0).description().contains("victim@example.com"));
    }

    @Test
    void crossIdentityCheckIsCaseInsensitiveAndIgnoresAnEmptyOtherUsername() {
        var exchanges = List.of(new FlowLeakScanner.CapturedExchange(4, "GET",
                "https://app.example.com/api/orders/501", 200,
                "{\"customer\":{\"email\":\"VICTIM@EXAMPLE.COM\"}}"));

        assertEquals(1, scanner.scanCrossIdentityLeak(exchanges, "A", "a@x.com", "B", "victim@example.com").size());
        assertTrue(scanner.scanCrossIdentityLeak(exchanges, "A", "a@x.com", "B", "").isEmpty());
        assertTrue(scanner.scanCrossIdentityLeak(exchanges, "A", "a@x.com", "B", null).isEmpty());
    }
}
