-- Verbose error / stack-trace disclosure probes (ERR-01) and their parameter-count auth-bypass
-- extension (ERR-02).

CREATE TABLE error_disclosure_probe (
    id               VARCHAR(36)   NOT NULL PRIMARY KEY,
    target_id        VARCHAR(36)   NOT NULL,
    label            VARCHAR(64)   NOT NULL,
    method           VARCHAR(8)    NOT NULL DEFAULT 'GET',
    url              VARCHAR(512)  NOT NULL,
    created_by       VARCHAR(255)  NOT NULL,
    created_at       DATETIME(6)   NOT NULL,
    CONSTRAINT fk_error_disclosure_probe_target FOREIGN KEY (target_id) REFERENCES target(id) ON DELETE CASCADE
);

CREATE INDEX idx_error_disclosure_probe_target ON error_disclosure_probe (target_id);
