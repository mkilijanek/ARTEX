-- downgrade-safe: yes: replaces the primary key of asm_observations by the same columns plus source; no row, column or other constraint changes, and no producer of this or an earlier release writes two sources for one fact, so an earlier release reads the same rows as before
-- Source in the durable observation key (issue #542, ADR 0022 C7: "source-specific observations are kept side by side,
-- never merged into one row"). The 5015 key (schedule_id, run_id, subject_kind, subject_key, kind) had no source, so a
-- second source's observation of the same subject and kind in one run was refused (db.ErrASMObservationConflict) and
-- the run's first observation won silently. The key now ends with source: a second source's observation is its own row,
-- and the same source's identical re-delivery is still a replay that writes nothing (db.RecordASMObservation).
-- Every stored row keeps its key: the old key was unique, so the new one, a superset, is too. The constraint keeps the
-- name PostgreSQL gave the inline key of 5015, so the drop recipe can restore the 5015 definition. The file of 5015 is
-- unchanged.
ALTER TABLE asm_observations
    DROP CONSTRAINT IF EXISTS asm_observations_pkey,
    ADD CONSTRAINT asm_observations_pkey PRIMARY KEY (schedule_id, run_id, subject_kind, subject_key, kind, source);
