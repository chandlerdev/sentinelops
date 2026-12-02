-- Browser-based reconnaissance / API discovery engine: a Playwright-driven crawl of one target that
-- records every page it visited and every API-looking request it observed, without sending any attack
-- payload. Findings it raises (insecure storage, secret-looking values in JS) flow through the normal
-- Finding table via ScanExecutor.ingest(), same as every other tool.

CREATE TABLE recon_crawl (
    id                   VARCHAR(36)  NOT NULL PRIMARY KEY,
    engagement_id        VARCHAR(36)  NOT NULL,
    target_id            VARCHAR(36)  NOT NULL,
    identity_id          VARCHAR(36)  NULL,
    status               VARCHAR(16)  NOT NULL DEFAULT 'QUEUED',
    started_at           DATETIME(6)  NULL,
    finished_at          DATETIME(6)  NULL,
    pages_discovered     INT          NOT NULL DEFAULT 0,
    endpoints_discovered INT          NOT NULL DEFAULT 0,
    error_summary        VARCHAR(1024) NULL,
    work_dir             VARCHAR(512) NULL,
    created_by           VARCHAR(255) NOT NULL,
    created_at           DATETIME(6)  NOT NULL,
    CONSTRAINT fk_recon_crawl_target   FOREIGN KEY (target_id)   REFERENCES target(id)        ON DELETE CASCADE,
    CONSTRAINT fk_recon_crawl_identity FOREIGN KEY (identity_id) REFERENCES test_identity(id)  ON DELETE SET NULL
);

CREATE INDEX idx_recon_crawl_target ON recon_crawl (target_id);
CREATE INDEX idx_recon_crawl_status ON recon_crawl (status);

CREATE TABLE discovered_page (
    id                VARCHAR(36)   NOT NULL PRIMARY KEY,
    crawl_id          VARCHAR(36)   NOT NULL,
    target_id         VARCHAR(36)   NOT NULL,
    url               VARCHAR(1024) NOT NULL,
    title             VARCHAR(512)  NULL,
    forms_count       INT           NOT NULL DEFAULT 0,
    source_link_from  VARCHAR(1024) NULL,
    discovered_at     DATETIME(6)   NOT NULL,
    CONSTRAINT fk_discovered_page_crawl  FOREIGN KEY (crawl_id)  REFERENCES recon_crawl(id) ON DELETE CASCADE,
    CONSTRAINT fk_discovered_page_target FOREIGN KEY (target_id) REFERENCES target(id)      ON DELETE CASCADE
);

CREATE INDEX idx_discovered_page_crawl ON discovered_page (crawl_id);

CREATE TABLE discovered_endpoint (
    id                   VARCHAR(36)   NOT NULL PRIMARY KEY,
    crawl_id             VARCHAR(36)   NOT NULL,
    target_id            VARCHAR(36)   NOT NULL,
    method               VARCHAR(8)    NOT NULL,
    url                  VARCHAR(1024) NOT NULL,
    headers_summary      TEXT          NULL,
    query_params         TEXT          NULL,
    request_body_schema  TEXT          NULL,
    response_status      INT           NULL,
    content_type         VARCHAR(128)  NULL,
    response_schema      TEXT          NULL,
    auth_indicator       BOOLEAN       NOT NULL DEFAULT FALSE,
    calling_page         VARCHAR(1024) NULL,
    discovered_at        DATETIME(6)   NOT NULL,
    CONSTRAINT fk_discovered_endpoint_crawl  FOREIGN KEY (crawl_id)  REFERENCES recon_crawl(id) ON DELETE CASCADE,
    CONSTRAINT fk_discovered_endpoint_target FOREIGN KEY (target_id) REFERENCES target(id)      ON DELETE CASCADE
);

CREATE INDEX idx_discovered_endpoint_crawl ON discovered_endpoint (crawl_id);
