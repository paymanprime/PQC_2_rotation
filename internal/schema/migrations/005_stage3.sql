-- Stage 3: runners, enrolment tokens, canary decisions, staged rotations
-- and rehearsal records. Same isolation rules as 003 and 004: tenant tables force
-- row-level security on app.tenant_id.

ALTER TABLE job DROP CONSTRAINT job_kind_check;
ALTER TABLE job ADD CONSTRAINT job_kind_check CHECK (kind IN ('scan.repo', 'scan.cloud', 'plan.change', 'verify.run', 'pr.open',
  'probe.endpoint', 'evidence.close', 'tenant.purge',
  'runner.job', 'canary.window', 'rotation.stage', 'deploykey.replace', 'lab.rehearse', 'cbom.export'));

-- A one-time enrolment token is stored only as its SHA-256.
CREATE TABLE enrolment_token (
  tenant_id  uuid NOT NULL REFERENCES tenant (id),
  token_hash bytea PRIMARY KEY CHECK (length(token_hash) = 32),
  expires_at timestamptz NOT NULL,
  used_at    timestamptz
);

CREATE TABLE runner (
  tenant_id   uuid NOT NULL REFERENCES tenant (id),
  id          text PRIMARY KEY,                 -- the certificate's common name
  cert_serial text NOT NULL UNIQUE,             -- the current certificate; a renewal replaces it
  not_after   timestamptz,
  allow_list  jsonb NOT NULL DEFAULT '{}',      -- as the runner reports it; enforced on the runner
  version     text,
  enrolled_at timestamptz NOT NULL DEFAULT now(),
  last_seen   timestamptz,
  revoked_at  timestamptz
);

-- Jobs for runners use the job table: the runner endpoint claims them for
-- the certificate's tenant (and runner, when a job names one) and stores
-- the result, which the worker reads.
ALTER TABLE job ADD COLUMN runner_id text;
ALTER TABLE job ADD COLUMN result jsonb;
CREATE INDEX job_runner_ready ON job (tenant_id, run_after) WHERE kind = 'runner.job' AND done_at IS NULL;

-- The runner CA's certificate, self-signed once with the KMS key by the
-- first runner-control task to start, and published to customers. Not
-- tenant data.
CREATE TABLE runner_ca (
  id         smallint PRIMARY KEY CHECK (id = 1),
  key_id     text NOT NULL,
  cert       bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- One row per canary decision, with the counts behind it.
CREATE TABLE canary_decision (
  tenant_id  uuid NOT NULL REFERENCES tenant (id),
  id         uuid NOT NULL DEFAULT gen_random_uuid(),
  change_id  uuid NOT NULL,
  action     text NOT NULL CHECK (action IN ('promote', 'rollback', 'insufficient')),
  reason     text NOT NULL,
  llr        double precision NOT NULL,
  totals     jsonb NOT NULL,
  decided_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, change_id) REFERENCES change (tenant_id, id)
);

-- Staged rotations (host keys, token keys, deploy keys): where each is.
CREATE TABLE rotation (
  tenant_id  uuid NOT NULL REFERENCES tenant (id),
  id         uuid NOT NULL DEFAULT gen_random_uuid(),
  kind       text NOT NULL CHECK (kind IN ('ssh-host-key', 'token-key', 'deploy-key')),
  subject    text NOT NULL,
  stage      int NOT NULL CHECK (stage BETWEEN 0 AND 3),
  plan       jsonb NOT NULL,                    -- dates or readiness rules for each stage
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);

-- Monthly rehearsal results: not tenant data.
CREATE TABLE rehearsal (
  template   text NOT NULL,
  server     text NOT NULL,
  at         timestamptz NOT NULL,
  pass       boolean NOT NULL,
  report     jsonb NOT NULL,
  PRIMARY KEY (template, server, at)
);

-- enrolment_token is written by the crossing point below, which runs as
-- the schema owner; on RDS the owner is not a superuser, so the table does
-- not force row-level security on its owner (as installation and
-- membership in 003). The services' role is filtered either way.
ALTER TABLE enrolment_token ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON enrolment_token
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['runner', 'canary_decision', 'rotation'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I
                      USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)
                      WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)', t);
  END LOOP;
END $$;

-- Crossing point: the runner endpoint knows a token, not its tenant.
CREATE FUNCTION redeem_enrolment(p_hash bytea)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE t uuid;
BEGIN
  UPDATE enrolment_token SET used_at = now()
   WHERE token_hash = p_hash AND used_at IS NULL AND expires_at > now()
  RETURNING tenant_id INTO t;
  RETURN t;   -- NULL: unknown, used or expired
END $$;
REVOKE EXECUTE ON FUNCTION redeem_enrolment(bytea) FROM PUBLIC;

