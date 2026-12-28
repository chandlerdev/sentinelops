package com.sentinelops.service.logic;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelops.entity.SessionType;
import com.sentinelops.entity.TestIdentity;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Runs one login attempt for a {@link TestIdentity} and captures whether a session was issued.
 * Used first by the "test login" check, and later by the auth/IDOR/checkout modules (phases 1, 2, 4) to
 * obtain a fresh session before replaying requests as that identity. The raw session value is returned
 * only to in-process callers (other services); it must never be serialized back to an API response.
 * <p>When the identity has an {@code otpVerifyUrl} configured, login is a second step: a real, dynamic OTP
 * code can't be guessed or stored, so step 1 (username+password) alone comes back with
 * {@code otpRequired=true} and no session - the caller (the UI, via a human typing the code they just
 * received) must call {@link #attempt(TestIdentity, String, String)} again with that code to finish.</p>
 */
@Component
public class LoginFlowRunner {

    private static final ObjectMapper JSON = new ObjectMapper();

    /** {@code sessionValue} is the bearer token or the raw Set-Cookie value; null when none was captured.
     *  {@code rawBody} is the raw login response body (null for a cookie session, or when the request itself
     *  failed), so a caller can pull a FURTHER field out of it (e.g. the identity's own customer/user id).
     *  {@code otpRequired} is true only when step 1 (password) succeeded but a configured OTP step 2 still
     *  needs a code - {@code success} stays false until that second step also succeeds. */
    public record LoginOutcome(boolean success, int httpStatus, boolean sessionCaptured, String sessionValue,
                               String detail, String rawBody, boolean otpRequired) {
        public LoginOutcome(boolean success, int httpStatus, boolean sessionCaptured, String sessionValue, String detail) {
            this(success, httpStatus, sessionCaptured, sessionValue, detail, null, false);
        }
        public LoginOutcome(boolean success, int httpStatus, boolean sessionCaptured, String sessionValue,
                            String detail, String rawBody) {
            this(success, httpStatus, sessionCaptured, sessionValue, detail, rawBody, false);
        }
        public static LoginOutcome failed(int status, String detail) {
            return new LoginOutcome(false, status, false, null, detail);
        }
    }

    /** Reads a dot-path (e.g. "data.customer.id") out of a JSON body; null if the body isn't JSON, the path
     *  doesn't resolve, or it isn't a plain text/number value. */
    public static String extractField(String jsonBody, String dotPath) {
        if (jsonBody == null || dotPath == null || dotPath.isBlank()) return null;
        JsonNode node;
        try {
            node = JSON.readTree(jsonBody);
        } catch (Exception ex) {
            return null;
        }
        for (String part : dotPath.split("\\.")) {
            if (part.isBlank()) continue;
            node = node.path(part);
        }
        if (node.isTextual()) return node.asText().isBlank() ? null : node.asText();
        if (node.isNumber()) return node.asText();
        return null;
    }

    private static String lastSegment(String dotPath) {
        int i = dotPath.lastIndexOf('.');
        return i < 0 ? dotPath : dotPath.substring(i + 1);
    }

    private final LoginHttpClient http;

    public LoginFlowRunner(LoginHttpClient http) {
        this.http = http;
    }

    public LoginOutcome attempt(TestIdentity identity, String plainPassword) {
        return attempt(identity, plainPassword, null);
    }

    /** {@code otpCode} is the code a human just typed in, read from whatever channel delivered the real
     *  OTP (email/SMS/authenticator) - this engine never generates, guesses or stores one. Pass null to
     *  only run step 1 (e.g. the first "test login" click, before the code even exists yet). */
    public LoginOutcome attempt(TestIdentity identity, String plainPassword, String otpCode) {
        String body;
        try {
            body = JSON.createObjectNode()
                    .put(identity.getUsernameField(), identity.getUsername())
                    .put(identity.getPasswordField(), plainPassword)
                    .toString();
        } catch (Exception ex) {
            return LoginOutcome.failed(0, "Could not build the login request.");
        }

        LoginHttpClient.Response res;
        try {
            res = http.post(identity.getLoginUrl(), body);
        } catch (Exception ex) {
            return LoginOutcome.failed(0, "The login request could not be sent: " + ex.getClass().getSimpleName());
        }

        if (res.status() < 200 || res.status() >= 300) {
            return LoginOutcome.failed(res.status(), "Login was refused (HTTP " + res.status() + "). "
                    + "Check the field names and the account's credentials.");
        }

        boolean needsOtp = identity.getOtpVerifyUrl() != null && !identity.getOtpVerifyUrl().isBlank();
        if (!needsOtp) {
            return extractSession(identity, res);
        }

        if (otpCode == null || otpCode.isBlank()) {
            return new LoginOutcome(false, res.status(), false, null,
                    "Password accepted; this identity needs an OTP code to finish logging in.", res.body(), true);
        }

        return attemptOtpStep(identity, otpCode, res);
    }

    private LoginOutcome attemptOtpStep(TestIdentity identity, String otpCode, LoginHttpClient.Response step1) {
        String otpFieldName = identity.getOtpField() == null || identity.getOtpField().isBlank() ? "otp" : identity.getOtpField();
        var otpBody = JSON.createObjectNode().put(otpFieldName, otpCode);

        String challengeField = identity.getOtpChallengeField();
        if (challengeField != null && !challengeField.isBlank()) {
            String challenge = extractField(step1.body(), challengeField);
            if (challenge != null) {
                String reqField = identity.getOtpChallengeRequestField() == null || identity.getOtpChallengeRequestField().isBlank()
                        ? lastSegment(challengeField) : identity.getOtpChallengeRequestField();
                otpBody.put(reqField, challenge);
            }
        }

        // Some sites link step 1 and step 2 with a short-lived cookie rather than a JSON challenge value -
        // forward whatever step 1 set so either style works without the tester having to know which one it is.
        Map<String, String> headers = new HashMap<>();
        List<String> setCookies = step1.headers().getOrDefault("set-cookie", List.of());
        if (!setCookies.isEmpty()) {
            headers.put("Cookie", setCookies.stream().map(sc -> sc.split(";", 2)[0]).collect(Collectors.joining("; ")));
        }

        LoginHttpClient.Response otpRes;
        try {
            otpRes = http.post(identity.getOtpVerifyUrl(), otpBody.toString(), headers);
        } catch (Exception ex) {
            return LoginOutcome.failed(0, "The OTP verification request could not be sent: " + ex.getClass().getSimpleName());
        }

        if (otpRes.status() < 200 || otpRes.status() >= 300) {
            return new LoginOutcome(false, otpRes.status(), false, null,
                    "OTP verification was refused (HTTP " + otpRes.status() + "). Check the code and field names.");
        }
        return extractSession(identity, otpRes);
    }

    /** Pulls the final session (cookie or bearer token) out of whichever response actually completes login -
     *  step 1 directly when there's no OTP step, or step 2's response when there is one. */
    private LoginOutcome extractSession(TestIdentity identity, LoginHttpClient.Response res) {
        if (identity.getSessionType() == SessionType.COOKIE) {
            List<String> setCookie = res.headers().getOrDefault("set-cookie", List.of());
            if (setCookie.isEmpty()) {
                return new LoginOutcome(false, res.status(), false, null,
                        "Login succeeded (HTTP " + res.status() + ") but no Set-Cookie header was returned.");
            }
            return new LoginOutcome(true, res.status(), true, setCookie.get(0),
                    "Login succeeded and a session cookie was captured.", res.body());
        }

        // HEADER_BEARER: pull the token out of the JSON body at the configured dot-path.
        String path = identity.getTokenPath() == null || identity.getTokenPath().isBlank() ? "token" : identity.getTokenPath();
        JsonNode node;
        try {
            node = JSON.readTree(res.body());
        } catch (Exception ex) {
            return new LoginOutcome(false, res.status(), false, null,
                    "Login succeeded (HTTP " + res.status() + ") but the response was not JSON.");
        }
        for (String part : path.split("\\.")) {
            if (part.isBlank()) continue;
            node = node.path(part);
        }
        if (!node.isTextual() || node.asText().isBlank()) {
            return new LoginOutcome(false, res.status(), false, null,
                    "Login succeeded (HTTP " + res.status() + ") but no token was found at \"" + path + "\" in the response.",
                    res.body());
        }
        return new LoginOutcome(true, res.status(), true, node.asText(), "Login succeeded and a token was captured.", res.body());
    }
}
