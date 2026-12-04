-- Guided Business Flow: a tester-authored, ordered sequence of UI steps (add to cart, checkout, fill
-- address/test-card fields, place order) replayed by a Playwright runner for one stored test identity at
-- a time, so the manual "log in, click through checkout, note the order id, repeat for a second account,
-- cross-check IDOR" workflow can be automated instead of clicked through by hand every time. See
-- BusinessFlowRecipeService / BusinessFlowRunService / BusinessFlowWorker.

CREATE TABLE business_flow_recipe (
    id              VARCHAR(36)   NOT NULL PRIMARY KEY,
    target_id       VARCHAR(36)   NOT NULL,
    label           VARCHAR(64)   NOT NULL,
    steps_json      TEXT          NOT NULL,
    order_id_path   VARCHAR(128)  NOT NULL DEFAULT 'id',
    created_by      VARCHAR(255)  NOT NULL,
    created_at      DATETIME(6)   NOT NULL,
    CONSTRAINT fk_business_flow_recipe_target FOREIGN KEY (target_id) REFERENCES target(id) ON DELETE CASCADE
);

CREATE INDEX idx_business_flow_recipe_target ON business_flow_recipe (target_id);

CREATE TABLE business_flow_run (
    id                        VARCHAR(36)   NOT NULL PRIMARY KEY,
    engagement_id             VARCHAR(36)   NOT NULL,
    target_id                 VARCHAR(36)   NOT NULL,
    recipe_id                 VARCHAR(36)   NOT NULL,
    identity_id               VARCHAR(36)   NOT NULL,
    status                    VARCHAR(16)   NOT NULL DEFAULT 'QUEUED',
    total_steps               INT           NOT NULL DEFAULT 0,
    current_step_index        INT           NOT NULL DEFAULT 0,
    current_step_description  VARCHAR(255)  NULL,
    extracted_order_id        VARCHAR(128)  NULL,
    order_detail_url          VARCHAR(1024) NULL,
    error_summary             VARCHAR(1024) NULL,
    work_dir                  VARCHAR(512)  NULL,
    started_at                DATETIME(6)   NULL,
    finished_at               DATETIME(6)   NULL,
    created_by                VARCHAR(255)  NOT NULL,
    created_at                DATETIME(6)   NOT NULL,
    CONSTRAINT fk_business_flow_run_recipe   FOREIGN KEY (recipe_id)   REFERENCES business_flow_recipe(id) ON DELETE CASCADE,
    CONSTRAINT fk_business_flow_run_target   FOREIGN KEY (target_id)   REFERENCES target(id)               ON DELETE CASCADE,
    CONSTRAINT fk_business_flow_run_identity FOREIGN KEY (identity_id) REFERENCES test_identity(id)         ON DELETE CASCADE
);

CREATE INDEX idx_business_flow_run_recipe ON business_flow_run (recipe_id);
CREATE INDEX idx_business_flow_run_status ON business_flow_run (status);
