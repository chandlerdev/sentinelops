-- Extends IDOR probes beyond read-only (GET) cross-account checks: a probe may now also use a write
-- method (PUT/POST/DELETE) with an optional JSON body, to check whether one account's session can
-- MODIFY another account's resource (e.g. another user's cart), not just read it.

ALTER TABLE idor_probe
    ADD COLUMN method        VARCHAR(8) NOT NULL DEFAULT 'GET' AFTER url_template,
    ADD COLUMN body_template TEXT       NULL      AFTER method;
