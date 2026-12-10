-- Vertical privilege escalation (ACC-02) and HTTP method tampering (ACC-08): one lower-privileged test
-- identity's session is sent, with a configured method, to a URL the tester asserts is role-restricted.

CREATE TABLE priv_esc_probe (
    id               VARCHAR(36)   NOT NULL PRIMARY KEY,
    target_id        VARCHAR(36)   NOT NULL,
    label            VARCHAR(64)   NOT NULL,
    identity_id      VARCHAR(36)   NOT NULL,
    method           VARCHAR(8)    NOT NULL,
    url              VARCHAR(512)  NOT NULL,
    body_template    VARCHAR(2000),
    created_by       VARCHAR(255)  NOT NULL,
    created_at       DATETIME(6)   NOT NULL,
    CONSTRAINT fk_priv_esc_probe_target   FOREIGN KEY (target_id)   REFERENCES target(id)        ON DELETE CASCADE,
    CONSTRAINT fk_priv_esc_probe_identity FOREIGN KEY (identity_id) REFERENCES test_identity(id)  ON DELETE CASCADE
);

CREATE INDEX idx_priv_esc_probe_target ON priv_esc_probe (target_id);
