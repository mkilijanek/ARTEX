-- downgrade-safe: yes: three new tables, no change to an existing table or column; earlier releases neither read nor write them
-- ASM asset, endpoint and observation storage (issue #383 [ASM-CORE-M2], parent #246 step 4, ADR 0022 decision 4):
-- durable, schedule-scoped inventory, so that inventory and history no longer live only in the per-run JSON artifacts.
-- Every key is the sha256 digest that asm.AssetKey and asm.EndpointKey compute over the schedule id (asm/endpoint.go), so
-- a row of one schedule can never be addressed from another. No raw observed value (header, body, title, banner,
-- certificate text, credential) is stored: an observation holds a bounded, allow-listed set of typed fields and an opaque
-- evidence reference.
--
-- Scope: every table starts its primary key with schedule_id and every foreign key between the tables is composite and
-- carries schedule_id, so the database itself refuses a row that points into another schedule. Deleting a schedule
-- cascades through all of them, like its runs. The foreign keys that point at assets and endpoints are DEFERRABLE
-- INITIALLY DEFERRED so that the cascade may remove the tables in any order; a delete of a referenced row on its own
-- still fails when its statement commits.
--
-- Observed evidence and assumption are separate:
-- asm_assets: one row per normalized host of a schedule. ownership, third_party and external_hosting are the server's
-- CLASSIFICATION of the host (an assumption derived from the scope, asm.Class), not an observation; they follow the newest
-- observation (an older, out-of-order delivery never rolls them back). first_seen and last_seen are the only observed
-- facts of the row and only move outwards (LEAST/GREATEST).
-- asm_endpoints: one row per endpoint identity (asset, IP, port, transport, optional scheme and vhost). The identity is
-- what the endpoint IS; first_seen/last_seen only move outwards. ip is a host address (no prefix), never IPv4-mapped IPv6.
-- asm_observations: what one run saw about one asset or endpoint, one row per (run, subject, kind). basis says whether the
-- row is a direct observation ('observed') or an inference that is not proof ('inferred', e.g. a service name guessed
-- from the port number: kind service_hint); the kind fixes the basis, by CHECK. source attributes the observation to the
-- check or provider that produced it (ADR 0022 section 3). fields is a JSON object of at most 2048 bytes (the write path
-- allows 1024 bytes of its canonical encoding and a fixed set of names per kind). run_id is required: deleting a run
-- removes only that run's observations (ON DELETE CASCADE); assets and endpoints, with their first/last seen history,
-- stay. The composite foreign key (run_id, schedule_id) uses the unique index asm_api_runs_scope_uq of migration 5012,
-- whose drop recipe runs after the one of this migration.
CREATE TABLE IF NOT EXISTS asm_assets (
    schedule_id      BIGINT      NOT NULL REFERENCES asm_schedules(id) ON DELETE CASCADE,
    asset_key        TEXT        NOT NULL CHECK (asset_key ~ '^[0-9a-f]{64}$'),
    host             TEXT        NOT NULL CHECK (length(host) BETWEEN 1 AND 255),
    ownership        TEXT        NOT NULL CHECK (ownership IN ('owned', 'unverified')),
    third_party      BOOLEAN     NOT NULL DEFAULT false,
    external_hosting BOOLEAN     NOT NULL DEFAULT false,
    first_seen       TIMESTAMPTZ NOT NULL,
    last_seen        TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (schedule_id, asset_key),
    CONSTRAINT asm_assets_host_uq UNIQUE (schedule_id, host),
    CONSTRAINT asm_assets_class_check CHECK (ownership = 'unverified' OR NOT (third_party OR external_hosting)),
    CONSTRAINT asm_assets_seen_check CHECK (first_seen <= last_seen)
);

CREATE TABLE IF NOT EXISTS asm_endpoints (
    schedule_id  BIGINT      NOT NULL REFERENCES asm_schedules(id) ON DELETE CASCADE,
    endpoint_key TEXT        NOT NULL CHECK (endpoint_key ~ '^[0-9a-f]{64}$'),
    asset_key    TEXT        NOT NULL,
    ip           INET        NOT NULL,
    port         INTEGER     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    transport    TEXT        NOT NULL CHECK (transport IN ('tcp', 'udp')),
    scheme       TEXT        NOT NULL DEFAULT '' CHECK (scheme IN ('', 'http', 'https')),
    vhost        TEXT        NOT NULL DEFAULT '' CHECK (length(vhost) <= 255),
    first_seen   TIMESTAMPTZ NOT NULL,
    last_seen    TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (schedule_id, endpoint_key),
    CONSTRAINT asm_endpoints_identity_uq UNIQUE (schedule_id, asset_key, ip, port, transport, scheme, vhost),
    CONSTRAINT asm_endpoints_asset_uq UNIQUE (schedule_id, endpoint_key, asset_key),
    CONSTRAINT asm_endpoints_asset_fk FOREIGN KEY (schedule_id, asset_key) REFERENCES asm_assets(schedule_id, asset_key) DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT asm_endpoints_ip_check CHECK (masklen(ip) = CASE family(ip) WHEN 4 THEN 32 ELSE 128 END
        AND NOT (family(ip) = 6 AND ip << inet '::ffff:0.0.0.0/96')),
    CONSTRAINT asm_endpoints_seen_check CHECK (first_seen <= last_seen)
);
CREATE INDEX IF NOT EXISTS asm_endpoints_asset_idx ON asm_endpoints (schedule_id, asset_key);

CREATE TABLE IF NOT EXISTS asm_observations (
    schedule_id  BIGINT      NOT NULL REFERENCES asm_schedules(id) ON DELETE CASCADE,
    run_id       BIGINT      NOT NULL,
    subject_kind TEXT        NOT NULL CHECK (subject_kind IN ('asset', 'endpoint')),
    subject_key  TEXT        NOT NULL CHECK (subject_key ~ '^[0-9a-f]{64}$'),
    kind         TEXT        NOT NULL CHECK (kind IN ('dns_a', 'dns_aaaa', 'dns_cname', 'ct_name',
                                                      'port_open', 'service', 'service_hint', 'tls', 'http')),
    asset_key    TEXT        NOT NULL,
    endpoint_key TEXT,
    basis        TEXT        NOT NULL CHECK (basis IN ('observed', 'inferred')),
    source       TEXT        NOT NULL CHECK (source ~ '^[a-z0-9_]{1,64}$'),
    fields       JSONB       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(fields) = 'object' AND octet_length(fields::text) <= 2048),
    evidence_ref TEXT        NOT NULL DEFAULT '' CHECK (evidence_ref ~ '^([A-Za-z0-9_-]{1,128})?$'),
    observed_at  TIMESTAMPTZ NOT NULL,
    recorded_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (schedule_id, run_id, subject_kind, subject_key, kind),
    CONSTRAINT asm_observations_run_fk FOREIGN KEY (run_id, schedule_id) REFERENCES asm_runs(id, schedule_id) ON DELETE CASCADE,
    CONSTRAINT asm_observations_asset_fk FOREIGN KEY (schedule_id, asset_key) REFERENCES asm_assets(schedule_id, asset_key) DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT asm_observations_endpoint_fk FOREIGN KEY (schedule_id, endpoint_key, asset_key) REFERENCES asm_endpoints(schedule_id, endpoint_key, asset_key) DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT asm_observations_subject_check CHECK (CASE subject_kind
        WHEN 'asset' THEN endpoint_key IS NULL AND subject_key = asset_key
        ELSE endpoint_key IS NOT NULL AND subject_key = endpoint_key END),
    CONSTRAINT asm_observations_kind_subject_check CHECK ((subject_kind = 'asset') = (kind IN ('dns_a', 'dns_aaaa', 'dns_cname', 'ct_name'))),
    CONSTRAINT asm_observations_basis_kind_check CHECK ((basis = 'inferred') = (kind = 'service_hint'))
);
CREATE INDEX IF NOT EXISTS asm_observations_subject_idx ON asm_observations (schedule_id, subject_kind, subject_key, observed_at);
CREATE INDEX IF NOT EXISTS asm_observations_run_idx ON asm_observations (run_id, schedule_id);
