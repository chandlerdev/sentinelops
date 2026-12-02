-- API Endpoint Intelligence: extends discovered_endpoint (already populated by the recon crawl) with
-- classification and ownership so it can double as a target-wide, deduplicated API inventory instead of
-- a raw per-crawl log. See EndpointClassifier / EndpointInventoryService.

ALTER TABLE discovered_endpoint
    ADD COLUMN path_params       TEXT         NULL,
    ADD COLUMN is_resource_based BOOLEAN      NOT NULL DEFAULT FALSE,
    ADD COLUMN state_changing    BOOLEAN      NOT NULL DEFAULT FALSE,
    ADD COLUMN owner_identity_id VARCHAR(36)  NULL,
    ADD COLUMN idor_status       VARCHAR(16)  NOT NULL DEFAULT 'UNTESTED';

ALTER TABLE discovered_endpoint
    ADD CONSTRAINT fk_discovered_endpoint_owner_identity
        FOREIGN KEY (owner_identity_id) REFERENCES test_identity(id) ON DELETE SET NULL;

-- Endpoints are looked up and listed by target from here on (ReconWorker upserts by target+method+url;
-- the API Inventory panel lists by target), not just by crawl.
CREATE INDEX idx_discovered_endpoint_target ON discovered_endpoint (target_id);
