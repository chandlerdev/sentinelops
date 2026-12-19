-- Generalized web-attack probes: CORS (WATK-01), clickjacking (WATK-02), open redirect (WATK-03),
-- forwarded-host trust (WATK-04), server-side template injection (WATK-05), CRLF/header injection
-- (WATK-06), SSRF (WATK-07), and secondary-token-without-auth binding (WATK-08).

CREATE TABLE web_attack_probe (
    id               VARCHAR(36)   NOT NULL PRIMARY KEY,
    target_id        VARCHAR(36)   NOT NULL,
    label            VARCHAR(64)   NOT NULL,
    check_type       VARCHAR(32)   NOT NULL,
    url              VARCHAR(512)  NOT NULL,
    http_method      VARCHAR(8)    NOT NULL DEFAULT 'GET',
    body_template    VARCHAR(4000),
    target_field     VARCHAR(128),
    target_location  VARCHAR(16),
    probe_value      VARCHAR(1024),
    created_by       VARCHAR(255)  NOT NULL,
    created_at       DATETIME(6)   NOT NULL,
    CONSTRAINT fk_web_attack_probe_target FOREIGN KEY (target_id) REFERENCES target(id) ON DELETE CASCADE
);

CREATE INDEX idx_web_attack_probe_target ON web_attack_probe (target_id);
