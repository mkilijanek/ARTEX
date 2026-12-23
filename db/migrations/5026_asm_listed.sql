-- downgrade-safe: yes: one new table, no change to an existing table, column or constraint; earlier releases neither read nor write it
-- Listed owned IP literals (issue #386, ADR 0022 section 2.4 "C7 listed record for an owned IP literal", owner decisions
-- of 2026-12-23, Q1 to Q5). Provisional number: the next free one after 5025 when this was written; renumber before
-- merge if another migration lands first.
--
-- A listed row states only that an owned IP address belongs to the defined scope of a schedule and that a run listed
-- it (asm_record_asset), with the time of the listing. It is not an observation of presence, not coverage, not a miss,
-- and no evidence for a removal, a resolution or first_seen, last_seen, missed_runs or new_assets: the presence epoch
-- of an address starts at its first qualifying observation, in the verified inventory of 5015 (asm_observations),
-- which no row here ever changes. Listing time and observation time are kept apart: assets.json never carries a listed
-- address that no observation saw. A row holds the schedule, the run, the normalized address, the source and the
-- listing time; there is no host name, no column for a banner, certificate text, a secret or a digest. The CHECK limits
-- the address to a short string (2 to 45 characters) of lower-case hex digits, colons and dots; it does not prove it is
-- an address. Address validity, and with it the exclusion of names, banners and digests, is enforced by the netip
-- validation of the write path (db.prepareASMListed).
--
-- The run writes its rows once, in its finalize transaction (db.ASMRunTx.RecordListed), so they commit with the run or
-- not at all; at most 5000 per run (the per-run asset cap). The same transaction prunes the schedule's rows to the
-- retained runs and the baseline (owner decision R1 on #386: at most (retention_runs + 1) x 5000 rows per schedule).
-- Deleting a run deletes its rows; deleting the schedule deletes everything. The migration changes no existing table
-- and deletes no row (R3: historical rows of the global assets table stay). The composite foreign key (run_id, schedule_id) uses the unique index asm_api_runs_scope_uq of
-- migration 5012. There is no separate (run_id, schedule_id) index: the primary key's leading columns (schedule_id,
-- run_id) serve the read by run, the prune and the cascade of a run or schedule delete (owner decision 6 on #386,
-- 2026-12-24, after EXPLAIN on PostgreSQL 16); (schedule_id, address) serves the per-schedule scans.
CREATE TABLE IF NOT EXISTS asm_listed_addresses (
    schedule_id BIGINT      NOT NULL REFERENCES asm_schedules(id) ON DELETE CASCADE,
    run_id      BIGINT      NOT NULL,
    address     TEXT        NOT NULL CHECK (address ~ '^[0-9a-f:.]{2,45}$'),
    source      TEXT        NOT NULL CHECK (source ~ '^[a-z0-9_]{1,64}$'),
    listed_at   TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (schedule_id, run_id, address),
    CONSTRAINT asm_listed_addresses_run_fk FOREIGN KEY (run_id, schedule_id) REFERENCES asm_runs(id, schedule_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS asm_listed_addresses_address_idx ON asm_listed_addresses (schedule_id, address);
