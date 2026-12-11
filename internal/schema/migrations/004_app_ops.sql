-- Stage 2, continued: what the App needs to run day to day.
--
-- repo_fact holds the answers people give to "assisted" findings (which
-- OpenSSL nginx runs with, which OpenSSH reads sshd_config, which Go
-- toolchain builds a module); the next scan of the repository uses them.
-- evidence holds the record of each merged change and how it was closed.
-- aws_connection keeps the regions to scan, for the daily rescan.

CREATE TABLE repo_fact (
  tenant_id uuid NOT NULL REFERENCES tenant (id),
  repo_id   bigint NOT NULL,
  key       text NOT NULL CHECK (key IN ('openssl', 'openssh', 'go')),
  value     text NOT NULL CHECK (length(value) <= 200),
  set_by    text NOT NULL,                       -- GitHub login of the person who answered
  set_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, repo_id, key),
  FOREIGN KEY (tenant_id, repo_id) REFERENCES repository (tenant_id, id)
);

CREATE TABLE evidence (
  tenant_id   uuid NOT NULL REFERENCES tenant (id),
  change_id   uuid NOT NULL,
  record      jsonb NOT NULL,                    -- the evidence bundle, sealed by digest
  digest      text NOT NULL,
  probe_host  text,                              -- the name re-checked after merge, if any
  probes      int NOT NULL DEFAULT 0,
  outcome     text CHECK (outcome IN ('pass', 'not-probeable', 'gave-up')),
  closed_at   timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, change_id),
  FOREIGN KEY (tenant_id, change_id) REFERENCES change (tenant_id, id)
);

-- A key-exchange change is verified only when a lab run stands behind its
-- template on the server version it was planned for; without one it is
-- unverified and cannot be opened as a pull request.
ALTER TABLE change DROP CONSTRAINT change_status_check;
ALTER TABLE change ADD CONSTRAINT change_status_check
  CHECK (status IN ('planned', 'verified', 'unverified', 'open', 'merged', 'closed', 'stale', 'blocked', 'failed'));
ALTER TABLE change ADD COLUMN server text;    -- the version the change depends on ("openssh 9.6"), for key exchange
ALTER TABLE change ADD COLUMN lab_run text;   -- the lab run cited, when there is one

ALTER TABLE aws_connection ADD COLUMN regions text[] NOT NULL DEFAULT '{us-east-1}';
ALTER TABLE aws_connection ADD COLUMN removed_at timestamptz;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['repo_fact', 'evidence'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I
                      USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)
                      WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)', t);
  END LOOP;
END $$;
