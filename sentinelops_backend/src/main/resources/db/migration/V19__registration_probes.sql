-- Registration/account-abuse probes (REG-01 duplicate email, REG-02 response leak, REG-03 mass assignment).
-- No test identity is referenced: each run creates its own throwaway account against the register_url.

CREATE TABLE registration_probe (
    id               VARCHAR(36)   NOT NULL PRIMARY KEY,
    target_id        VARCHAR(36)   NOT NULL,
    label            VARCHAR(64)   NOT NULL,
    register_url     VARCHAR(512)  NOT NULL,
    method           VARCHAR(8)    NOT NULL DEFAULT 'POST',
    body_template    VARCHAR(2000) NOT NULL,
    created_by       VARCHAR(255)  NOT NULL,
    created_at       DATETIME(6)   NOT NULL,
    CONSTRAINT fk_registration_probe_target FOREIGN KEY (target_id) REFERENCES target(id) ON DELETE CASCADE
);

CREATE INDEX idx_registration_probe_target ON registration_probe (target_id);
