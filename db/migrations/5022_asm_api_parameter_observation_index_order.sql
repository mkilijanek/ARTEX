-- downgrade-safe: yes: one index replaced by another on the same table, no change to a table, column, constraint or row; earlier releases neither read nor depend on either
-- Stable plan for the foreign key check of asm_api_schema_claims against asm_api_parameter_observations (issue #501,
-- measured in #426/#499). That check looks up (schedule_id, source_id, revision_id, parameter_id), the primary key. The
-- 5018 index (schedule_id, source_id, revision_id, operation_id) shares the first three columns with it, so while the
-- table has no statistics (a new deployment, a new schedule's first imports until autoanalyze) the planner rates both
-- at one row and picked the 5018 index, filtering parameter_id over the whole revision: about 20,000 rows per check,
-- 40,000 checks per maximum import, 175 s measured for the first import. This index holds the same four columns with
-- operation_id second, so it still serves the ON DELETE CASCADE lookup from asm_api_operation_observations (all four
-- columns by equality), but only schedule_id is a leading column the claims check can bind, so it never rates as a
-- one-row path for that check. It replaces the 5018 index; the file of 5018 stays as it is.
CREATE INDEX IF NOT EXISTS asm_api_parameter_observations_op_rev_idx
    ON asm_api_parameter_observations (schedule_id, operation_id, source_id, revision_id);
DROP INDEX IF EXISTS asm_api_parameter_observations_opobs_idx;
