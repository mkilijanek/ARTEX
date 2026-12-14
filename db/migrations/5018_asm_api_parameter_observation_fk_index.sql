-- downgrade-safe: yes: one new index on an existing table, no change to a table, column, constraint or row; earlier releases neither read nor depend on it
-- Index of the foreign key of asm_api_parameter_observations to asm_api_operation_observations (issue #425, measured in
-- #424): (schedule_id, source_id, revision_id, operation_id), the column order of that ON DELETE CASCADE key. Without it,
-- every operation observation that db.pruneAPIDetails deletes makes the cascade scan the revision's whole primary-key
-- range of parameter observations; with it, each cascade lookup is an index-only scan of a few pages. It costs about
-- 18 bytes per parameter observation. Nothing reads it except the planner; no query, row or constraint changes.
CREATE INDEX IF NOT EXISTS asm_api_parameter_observations_opobs_idx
    ON asm_api_parameter_observations (schedule_id, source_id, revision_id, operation_id);
