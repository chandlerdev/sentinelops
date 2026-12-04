package com.sentinelops.service.logic;

import com.sentinelops.entity.Severity;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Scans every response captured during a Guided Business Flow run (from the login response onward) for
 * data that should never appear in an API response:
 * <ul>
 *   <li>a raw, unredacted card number (Luhn-valid) or CVV/security-code field — meaningful on a SINGLE
 *       flow run by itself;</li>
 *   <li>one identity's own username/email showing up in a response captured under the OTHER identity's
 *       session — only meaningful once two identities' flows exist for the same recipe.</li>
 * </ul>
 * Never returns or stores the raw matched value: only a sha256 hash and a short masked preview, the same
 * redaction discipline the recon engine's own JS-secret scanner already uses. Pure and Playwright-free,
 * so it is unit-testable with synthetic response bodies.
 */
@Component
public class FlowLeakScanner {

    public record CapturedExchange(int stepIndex, String method, String url, Integer status, String body) {}

    public enum LeakType { RAW_CARD_NUMBER, RAW_CVV, CROSS_IDENTITY_LEAK }

    public record Result(LeakType type, Severity severity, String location, String description) {}

    // Digit runs of plausible PAN length (13-19), optionally grouped by spaces/dashes.
    private static final Pattern CARD_NUMBER = Pattern.compile("\\b(?:\\d[ -]?){13,19}\\b");
    private static final Pattern CVV_FIELD = Pattern.compile(
            "(?i)\"(?:cvv|cvv2|cvc|securityCode)\"\\s*:\\s*\"?(\\d{3,4})\"?");

    /** Phase 1: raw-secret-in-response check. Meaningful on a single flow run by itself. */
    public List<Result> scanRawSecrets(List<CapturedExchange> exchanges) {
        List<Result> out = new ArrayList<>();
        if (exchanges == null) return out;
        for (CapturedExchange ex : exchanges) {
            if (ex.body() == null || ex.body().isBlank()) continue;
            String location = (ex.method() == null ? "?" : ex.method()) + " " + (ex.url() == null ? "?" : ex.url());

            Matcher card = CARD_NUMBER.matcher(ex.body());
            while (card.find()) {
                String digits = card.group().replaceAll("[ -]", "");
                if (digits.length() >= 13 && digits.length() <= 19 && luhnValid(digits)) {
                    out.add(new Result(LeakType.RAW_CARD_NUMBER, Severity.CRITICAL, location,
                            "A response captured during the guided business flow contained what looks like a "
                                    + "raw, unredacted card number (Luhn-valid, " + digits.length() + " digits). "
                                    + "Hash: " + sha256(digits) + ". Preview: " + mask(digits) + ". The matched "
                                    + "value itself was never stored; confirm in the captured traffic before "
                                    + "treating this as sensitive (check whether this is expected from a SANDBOX "
                                    + "payment gateway)."));
                }
            }

            Matcher cvv = CVV_FIELD.matcher(ex.body());
            while (cvv.find()) {
                String digits = cvv.group(1);
                if (digits == null) continue;
                out.add(new Result(LeakType.RAW_CVV, Severity.CRITICAL, location,
                        "A response captured during the guided business flow echoed back a CVV/security-code "
                                + "field. Hash: " + sha256(digits) + ". A CVV must never be stored or echoed back "
                                + "by the server after authorization, even against a sandboxed payment gateway."));
            }
        }
        return out;
    }

    /**
     * Phase 2: cross-identity leak check. For each exchange captured under {@code sessionIdentityLabel}'s
     * OWN flow, flags it if the body contains the OTHER identity's username/email verbatim. Only
     * meaningful once a second identity's flow of the SAME recipe also exists.
     */
    public List<Result> scanCrossIdentityLeak(List<CapturedExchange> exchanges, String sessionIdentityLabel,
                                              String sessionIdentityUsername, String otherIdentityLabel,
                                              String otherIdentityUsername) {
        List<Result> out = new ArrayList<>();
        if (exchanges == null || otherIdentityUsername == null || otherIdentityUsername.isBlank()) return out;
        String needle = otherIdentityUsername.toLowerCase(Locale.ROOT);
        for (CapturedExchange ex : exchanges) {
            if (ex.body() == null || ex.body().isBlank()) continue;
            if (!ex.body().toLowerCase(Locale.ROOT).contains(needle)) continue;
            String location = (ex.method() == null ? "?" : ex.method()) + " " + (ex.url() == null ? "?" : ex.url());
            out.add(new Result(LeakType.CROSS_IDENTITY_LEAK, Severity.HIGH, location,
                    (sessionIdentityLabel == null ? "This identity" : sessionIdentityLabel) + "'s own session "
                            + "received a response (during the guided business flow) that contained "
                            + (otherIdentityLabel == null ? "another identity's" : otherIdentityLabel + "'s")
                            + " username/email. Hash: " + sha256(otherIdentityUsername) + ". The server may be "
                            + "returning another customer's account data in this response; the matched value "
                            + "itself was never stored, only its hash."));
        }
        return out;
    }

    private static boolean luhnValid(String digits) {
        int sum = 0;
        boolean alt = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int n = digits.charAt(i) - '0';
            if (alt) { n *= 2; if (n > 9) n -= 9; }
            sum += n;
            alt = !alt;
        }
        return sum % 10 == 0;
    }

    private static String mask(String digits) {
        if (digits.length() <= 4) return "*".repeat(digits.length());
        return "*".repeat(digits.length() - 4) + digits.substring(digits.length() - 4);
    }

    private static String sha256(String s) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(d);
        } catch (Exception ex) {
            return "unavailable";
        }
    }
}
