-- Optional second login step for sites that gate the real session behind an OTP/MFA code after
-- username+password succeeds. All four columns stay NULL for every identity that doesn't need this -
-- the engine falls back to the existing single-step flow exactly as before.
ALTER TABLE test_identity
    ADD COLUMN otp_verify_url          VARCHAR(512) NULL,
    ADD COLUMN otp_field               VARCHAR(64)  NULL,
    ADD COLUMN otp_challenge_field     VARCHAR(128) NULL,
    ADD COLUMN otp_challenge_req_field VARCHAR(64)  NULL;
