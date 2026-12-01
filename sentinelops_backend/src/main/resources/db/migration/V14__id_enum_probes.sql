-- Sequential/incremental id enumeration (IDOR by guessable id): ONE test identity logs in, the engine
-- extracts that identity's own id straight out of the login response (no manual resource id needed),
-- then tries nearby ids (own id +/- 1..range) with the SAME session to see whether another customer's
-- data (e.g. a neighbouring user id or order id) is returned.

CREATE TABLE id_enum_probe (
    id               VARCHAR(36)  NOT NULL PRIMARY KEY,
    target_id        VARCHAR(36)  NOT NULL,
    label            VARCHAR(64)  NOT NULL,
    url_template     VARCHAR(512) NOT NULL,
    identity_id      VARCHAR(36)  NOT NULL,
    id_path          VARCHAR(255) NOT NULL,
    id_range         INT          NOT NULL DEFAULT 2,
    created_by       VARCHAR(255) NOT NULL,
    created_at       DATETIME(6)  NOT NULL,
    CONSTRAINT fk_id_enum_probe_target   FOREIGN KEY (target_id)   REFERENCES target(id)        ON DELETE CASCADE,
    CONSTRAINT fk_id_enum_probe_identity FOREIGN KEY (identity_id) REFERENCES test_identity(id)  ON DELETE CASCADE
);

CREATE INDEX idx_id_enum_probe_target ON id_enum_probe (target_id);
