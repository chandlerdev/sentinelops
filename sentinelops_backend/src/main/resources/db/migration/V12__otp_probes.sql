-- OTP / email-verification probes: response-leak check (OTP-01), incorrect-OTP-accepted check (OTP-02),
-- OTP-reuse check (OTP-03) and OTP-expiry check (OTP-04). Reuse/expiry chain off a code captured from the
-- probe's own "send OTP" response, never a brute-forced or externally-trapped value.

CREATE TABLE otp_probe (
    id                       VARCHAR(36)  NOT NULL PRIMARY KEY,
    target_id                VARCHAR(36)  NOT NULL,
    label                    VARCHAR(64)  NOT NULL,
    send_otp_url             VARCHAR(512) NULL,
    send_otp_method          VARCHAR(8)   NOT NULL DEFAULT 'POST',
    send_otp_body_template   TEXT         NULL,
    verify_otp_url           VARCHAR(512) NOT NULL,
    verify_otp_method        VARCHAR(8)   NOT NULL DEFAULT 'POST',
    verify_otp_body_template TEXT         NOT NULL,
    expiry_wait_seconds      INT          NOT NULL DEFAULT 0,
    created_by               VARCHAR(255) NOT NULL,
    created_at               DATETIME(6)  NOT NULL,
    CONSTRAINT fk_otp_probe_target FOREIGN KEY (target_id) REFERENCES target(id) ON DELETE CASCADE
);

CREATE INDEX idx_otp_probe_target ON otp_probe (target_id);
