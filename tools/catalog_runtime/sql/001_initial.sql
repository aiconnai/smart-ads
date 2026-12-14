CREATE TABLE catalog_cell (
    cell_ref TEXT PRIMARY KEY,
    genesis_digest TEXT NOT NULL,
    head_digest TEXT NOT NULL,
    head_epoch BIGINT NOT NULL CHECK (head_epoch >= 0),
    head_version BIGINT NOT NULL CHECK (head_version >= 0),
    chain_digest TEXT NOT NULL
);

CREATE TABLE catalog_cut (
    cut_id TEXT PRIMARY KEY,
    cell_ref TEXT NOT NULL REFERENCES catalog_cell (cell_ref),
    linearization_id TEXT NOT NULL UNIQUE,
    receipt_digest TEXT NOT NULL UNIQUE,
    genesis_digest TEXT UNIQUE,
    old_digest TEXT NOT NULL,
    old_epoch BIGINT NOT NULL,
    new_digest TEXT NOT NULL,
    new_epoch BIGINT NOT NULL,
    generation_digest TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('intent', 'committed', 'abandoned')),
    chain_digest TEXT
);

CREATE UNIQUE INDEX catalog_cut_one_open_intent ON catalog_cut (cell_ref) WHERE state = 'intent';

CREATE UNIQUE INDEX catalog_cut_one_per_epoch ON catalog_cut (cell_ref, new_epoch) WHERE state = 'committed';

CREATE TABLE catalog_genesis_consumption (
    genesis_digest TEXT PRIMARY KEY,
    cell_ref TEXT NOT NULL,
    cut_id TEXT NOT NULL UNIQUE
);

INSERT INTO catalog_schema_meta (meta_key, meta_value)
VALUES ('schema_version', '1')
ON CONFLICT (meta_key) DO UPDATE SET meta_value = excluded.meta_value;
