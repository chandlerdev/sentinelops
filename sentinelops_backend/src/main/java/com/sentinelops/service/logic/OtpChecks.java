package com.sentinelops.service.logic;

import com.sentinelops.entity.Severity;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * OTP / email-verification probe (see PENTEST_COVERAGE_PLAN.md): OTP-01 (the code leaks back in the "send
 * OTP" response body), OTP-02 (an obviously wrong code is still accepted), OTP-03 (a correct code is
 * accepted twice - reuse) and OTP-04 (a code is still accepted after a wait - expiry).
 *
 * OTP-03 and OTP-04 only run when OTP-01 (or a fresh send, for OTP-04) manages to capture a real code from
 * the response body - there is no brute-forcing and no third-party inbox integration here, by design: see
 * the "no continuous/one-by-one OTP guessing" constraint in PENTEST_COVERAGE_PLAN.md. Every check sends at
 * most two requests (OTP-04 sends one send + one verify, with a single bounded sleep in between).
 */
@Component
public class OtpChecks {

    public enum Verdict { VULNERABLE, NOT_VULNERABLE, NEEDS_MANUAL_REVIEW }

    public record Result(String checkId, String title, Verdict verdict, Severity severity, String location,
                         String description, String remediation) {
        static Result review(String checkId, String title, String location, String why) {
            return new Result(checkId, title, Verdict.NEEDS_MANUAL_REVIEW, Severity.INFORMATIONAL, location, why, null);
        }
        static Result clean(String checkId, String title, String location, String note) {
            return new Result(checkId, title, Verdict.NOT_VULNERABLE, Severity.INFORMATIONAL, location, note, null);
        }
    }

    /** "otp": "123456", "code":"1234", "verificationCode": 123456, etc. - a plausible 4-8 digit code near a likely key. */
    private static final Pattern LEAKED_CODE = Pattern.compile(
            "(?i)\"(?:otp|otp_code|otpcode|code|pin|verification_?code)\"\\s*:\\s*\"?(\\d{4,8})\"?");
    private static final Pattern FAILURE_WORD = Pattern.compile(
            "(?i)\"(?:success|verified|valid|ok)\"\\s*:\\s*false|\\b(invalid|incorrect|expired|mismatch|denied)\\b");

    private final OtpHttpClient http;

    public OtpChecks(OtpHttpClient http) {
        this.http = http;
    }

    private boolean ok(int status) { return status >= 200 && status < 300; }

    private String captureLeakedCode(String body) {
        if (body == null) return null;
        Matcher m = LEAKED_CODE.matcher(body);
        return m.find() ? m.group(1) : null;
    }

    private boolean looksSuccessful(OtpHttpClient.Result r) {
        return ok(r.status()) && !FAILURE_WORD.matcher(r.body() == null ? "" : r.body()).find();
    }

    private String withCode(String bodyTemplate, String code) {
        return bodyTemplate.replace("{{OTP}}", code);
    }

    public List<Result> checkAll(String sendUrl, String sendMethod, String sendBody, String verifyUrl,
                                 String verifyMethod, String verifyBodyTemplate, int expiryWaitSeconds) {
        List<Result> out = new ArrayList<>();

        String leak01Id = "OTP-01", leak01Title = "OTP returned in the send-OTP response body";
        String bypass02Id = "OTP-02", bypass02Title = "An incorrect OTP is accepted";
        String reuse03Id = "OTP-03", reuse03Title = "A correct OTP is accepted more than once (reuse)";
        String expiry04Id = "OTP-04", expiry04Title = "An OTP is still accepted after a wait (expiry)";

        String capturedCode = null;
        if (sendUrl == null || sendUrl.isBlank()) {
            out.add(Result.review(leak01Id, leak01Title, verifyUrl,
                    "No send-OTP endpoint configured on this probe, so the response could not be inspected."));
        } else {
            try {
                var sendRes = http.send(sendMethod, sendUrl, sendBody, null, null);
                capturedCode = captureLeakedCode(sendRes.body());
                if (capturedCode != null) {
                    out.add(new Result(leak01Id, leak01Title, Verdict.VULNERABLE, Severity.HIGH, sendUrl,
                            "The send-OTP response body contains what looks like the OTP itself (a "
                                    + capturedCode.length() + "-digit code next to an otp/code/pin field), so anyone "
                                    + "who can call this endpoint can read the code without ever receiving the email/SMS.",
                            "Never return the OTP (or any value derived from it) in an API response. Only deliver it "
                                    + "through the out-of-band channel (email/SMS)."));
                } else {
                    out.add(Result.clean(leak01Id, leak01Title, sendUrl, "No OTP value found in the send-OTP response body."));
                }
            } catch (Exception ex) {
                out.add(Result.review(leak01Id, leak01Title, sendUrl,
                        "The send-OTP request could not be sent: " + ex.getClass().getSimpleName()));
            }
        }

        String wrongCode = "000000".equals(capturedCode) ? "111111" : "000000";
        try {
            var wrongRes = http.send(verifyMethod, verifyUrl, withCode(verifyBodyTemplate, wrongCode), null, null);
            if (looksSuccessful(wrongRes)) {
                out.add(new Result(bypass02Id, bypass02Title, Verdict.VULNERABLE, Severity.HIGH, verifyUrl,
                        "Submitting an arbitrary, incorrect code (\"" + wrongCode + "\") to the verify-OTP endpoint "
                                + "was still accepted (status " + wrongRes.status() + ", no failure indicator in the body).",
                        "Always check the submitted code against the one actually issued, server-side, before marking "
                                + "the identity/action as verified. Never let the client decide verification passed."));
            } else {
                out.add(Result.clean(bypass02Id, bypass02Title, verifyUrl,
                        "An incorrect code was correctly rejected (status " + wrongRes.status() + ")."));
            }
        } catch (Exception ex) {
            out.add(Result.review(bypass02Id, bypass02Title, verifyUrl,
                    "The verify-OTP request could not be sent: " + ex.getClass().getSimpleName()));
        }

        if (capturedCode == null) {
            out.add(Result.review(reuse03Id, reuse03Title, verifyUrl,
                    "Could not test reuse: no OTP value was captured from the send-OTP response (OTP-01 above)."));
        } else {
            try {
                var first = http.send(verifyMethod, verifyUrl, withCode(verifyBodyTemplate, capturedCode), null, null);
                if (!looksSuccessful(first)) {
                    out.add(Result.review(reuse03Id, reuse03Title, verifyUrl,
                            "The captured code was not accepted on the first attempt (status " + first.status()
                                    + "); cannot test reuse with it."));
                } else {
                    var second = http.send(verifyMethod, verifyUrl, withCode(verifyBodyTemplate, capturedCode), null, null);
                    if (looksSuccessful(second)) {
                        out.add(new Result(reuse03Id, reuse03Title, Verdict.VULNERABLE, Severity.MEDIUM, verifyUrl,
                                "The same OTP was accepted twice in a row (status " + second.status() + " both times). "
                                        + "A one-time code should be consumed/invalidated after its first successful use.",
                                "Invalidate the OTP server-side (delete it or mark it used) as soon as it is verified "
                                        + "once, so a captured or overheard code cannot be replayed."));
                    } else {
                        out.add(Result.clean(reuse03Id, reuse03Title, verifyUrl,
                                "Reusing the same OTP a second time was correctly rejected (status " + second.status() + ")."));
                    }
                }
            } catch (Exception ex) {
                out.add(Result.review(reuse03Id, reuse03Title, verifyUrl,
                        "The reuse check could not complete: " + ex.getClass().getSimpleName()));
            }
        }

        if (expiryWaitSeconds <= 0) {
            out.add(Result.review(expiry04Id, expiry04Title, verifyUrl,
                    "Expiry check skipped: this probe has no wait time configured."));
        } else if (sendUrl == null || sendUrl.isBlank()) {
            out.add(Result.review(expiry04Id, expiry04Title, verifyUrl,
                    "Expiry check skipped: no send-OTP endpoint configured, so a fresh code could not be captured."));
        } else {
            try {
                var freshSend = http.send(sendMethod, sendUrl, sendBody, null, null);
                String freshCode = captureLeakedCode(freshSend.body());
                if (freshCode == null) {
                    out.add(Result.review(expiry04Id, expiry04Title, verifyUrl,
                            "Could not capture a fresh OTP value to test expiry (the send-OTP response did not leak one)."));
                } else {
                    Thread.sleep(expiryWaitSeconds * 1000L);
                    var afterWait = http.send(verifyMethod, verifyUrl, withCode(verifyBodyTemplate, freshCode), null, null);
                    if (looksSuccessful(afterWait)) {
                        out.add(new Result(expiry04Id, expiry04Title, Verdict.VULNERABLE, Severity.MEDIUM, verifyUrl,
                                "An OTP was still accepted " + expiryWaitSeconds + " seconds after being issued (status "
                                        + afterWait.status() + ").",
                                "Give every OTP a short, server-enforced expiry (a few minutes) and reject it once that "
                                        + "window has passed, regardless of whether it is otherwise correct."));
                    } else {
                        out.add(Result.clean(expiry04Id, expiry04Title, verifyUrl,
                                "The OTP was correctly rejected " + expiryWaitSeconds + " seconds after being issued "
                                        + "(status " + afterWait.status() + "). Note: a longer real expiry window was not tested."));
                    }
                }
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                out.add(Result.review(expiry04Id, expiry04Title, verifyUrl, "The expiry check was interrupted."));
            } catch (Exception ex) {
                out.add(Result.review(expiry04Id, expiry04Title, verifyUrl,
                        "The expiry check could not complete: " + ex.getClass().getSimpleName()));
            }
        }

        return out;
    }
}
