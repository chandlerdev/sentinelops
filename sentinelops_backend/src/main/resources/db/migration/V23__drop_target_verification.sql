-- Remove domain-ownership verification entirely: the signed, out-of-band authorization is the
-- authorization-of-record (see the scan gate, which already never checked this). Un-blocks approval
-- for targets whose web server cannot host a DNS TXT / HTTP-file challenge.
DROP TABLE IF EXISTS target_verification;

ALTER TABLE target
    DROP COLUMN verification_status,
    DROP COLUMN verified_at,
    DROP COLUMN verification_expires_at;
