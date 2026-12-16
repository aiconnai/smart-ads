-- 0: only the publication request is pinned. 1: the stored snapshot object was read back and verified.
ALTER TABLE catalog_snapshot_publication
ADD COLUMN object_confirmed INTEGER NOT NULL DEFAULT 0 CHECK (object_confirmed IN (0, 1));

INSERT INTO catalog_schema_meta (meta_key, meta_value)
VALUES ('schema_version', '3')
ON CONFLICT (meta_key) DO UPDATE SET meta_value = excluded.meta_value;
