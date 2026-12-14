-- No-session forced-browsing probes (ACC-09). The run sends NO auth header/cookie at all.

CREATE TABLE auth_bypass_probe (
    id               VARCHAR(36)   NOT NULL PRIMARY KEY,
    target_id        VARCHAR(36)   NOT NULL,
    label            VARCHAR(64)   NOT NULL,
    method           VARCHAR(8)    NOT NULL DEFAULT 'GET',
    url              VARCHAR(512)  NOT NULL,
    body_template    VARCHAR(2000),
    created_by       VARCHAR(255)  NOT NULL,
    created_at       DATETIME(6)   NOT NULL,
    CONSTRAINT fk_auth_bypass_probe_target FOREIGN KEY (target_id) REFERENCES target(id) ON DELETE CASCADE
);

CREATE INDEX idx_auth_bypass_probe_target ON auth_bypass_probe (target_id);
