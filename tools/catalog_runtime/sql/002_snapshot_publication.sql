CREATE TABLE catalog_snapshot_publication (
    cut_id TEXT PRIMARY KEY REFERENCES catalog_cut (cut_id),
    snapshot_json TEXT NOT NULL,
    object_digest TEXT NOT NULL
);

INSERT INTO catalog_schema_meta (meta_key, meta_value)
VALUES ('schema_version', '2')
ON CONFLICT (meta_key) DO UPDATE SET meta_value = excluded.meta_value;
