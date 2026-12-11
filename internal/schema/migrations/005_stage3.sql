-- Stage 3: runners, enrolment tokens, canaries and their decisions, staged
-- rotations and deploy keys. Same isolation rules as 003 and 004: tenant tables force
-- row-level security on app.tenant_id.

ALTER TABLE job DROP CONSTRAINT job_kind_check;
ALTER TABLE job ADD CONSTRAINT job_kind_check CHECK (kind IN ('scan.repo', 'scan.cloud', 'plan.change', 'verify.run', 'pr.open',
  'probe.endpoint', 'evidence.close', 'tenant.purge',
  'runner.job', 'canary.window', 'rotation.stage', 'deploykey.replace'));

-- Token-signing keys found in repositories are findings too.
ALTER TABLE finding DROP CONSTRAINT finding_surface_check;
ALTER TABLE finding ADD CONSTRAINT finding_surface_check CHECK (surface IN ('cert', 'tls', 'ssh', 'token'));
ALTER TABLE finding DROP CONSTRAINT finding_status_check;
ALTER TABLE finding ADD CONSTRAINT finding_status_check CHECK (status IN ('renewal-will-fail', 'affected', 'unknown', 'compliant',
  'change', 'assisted', 'blocked', 'weak', 'quantum-vulnerable'));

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

-- A canary watches the staged rollout of one change: the plan's steps
-- with the hosts (arms) each step compares, where the runner reads each
-- arm's logs, and how far it has read.
CREATE TABLE canary (
  tenant_id  uuid NOT NULL REFERENCES tenant (id),
  id         uuid NOT NULL DEFAULT gen_random_uuid(),
  change_id  uuid NOT NULL,
  spec       jsonb NOT NULL,                    -- steps and arms, window length, the controller's settings
  plan       jsonb NOT NULL,                    -- the rollout plan as it stands: step, state, log
  cursors    jsonb NOT NULL DEFAULT '{}',       -- per arm and file: the runner's position in the log
  state      text NOT NULL CHECK (state IN ('marking', 'watching', 'soak', 'waiting', 'done', 'rolled-back', 'stopped')),
  note       text,                              -- why it stopped, when it did
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, change_id) REFERENCES change (tenant_id, id)
);

-- Every window the controller saw, so a decision can be replayed and
-- checked: one row per window, with one entry per client class.
CREATE TABLE canary_window (
  tenant_id uuid NOT NULL REFERENCES tenant (id),
  canary_id uuid NOT NULL,
  step      int NOT NULL,
  n         int NOT NULL,
  soak      boolean NOT NULL DEFAULT false,
  windows   jsonb NOT NULL,
  at        timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, canary_id, step, n),
  FOREIGN KEY (tenant_id, canary_id) REFERENCES canary (tenant_id, id)
);

-- One row per canary decision, with the counts behind it. M6 counts the
-- rollbacks the customer judged unnecessary after looking at the counts.
CREATE TABLE canary_decision (
  tenant_id  uuid NOT NULL REFERENCES tenant (id),
  id         uuid NOT NULL DEFAULT gen_random_uuid(),
  change_id  uuid NOT NULL,
  canary_id  uuid NOT NULL,
  step       int NOT NULL,
  action     text NOT NULL CHECK (action IN ('promote', 'rollback', 'insufficient')),
  reason     text NOT NULL,
  llr        double precision NOT NULL,
  totals     jsonb NOT NULL,
  windows    int NOT NULL,
  judged     text CHECK (judged IN ('right', 'unnecessary')),
  judged_by  text,
  decided_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, canary_id, step, action),
  FOREIGN KEY (tenant_id, change_id) REFERENCES change (tenant_id, id),
  FOREIGN KEY (tenant_id, canary_id) REFERENCES canary (tenant_id, id)
);

-- Staged rotations (host keys, token keys, deploy keys): where each is.
CREATE TABLE rotation (
  tenant_id  uuid NOT NULL REFERENCES tenant (id),
  id         uuid NOT NULL DEFAULT gen_random_uuid(),
  kind       text NOT NULL CHECK (kind IN ('ssh-host-key', 'token-key', 'deploy-key')),
  repo_id    bigint NOT NULL,
  subject    text NOT NULL,
  stage      int NOT NULL CHECK (stage BETWEEN 0 AND 3),
  state      text NOT NULL DEFAULT 'running' CHECK (state IN ('running', 'waiting', 'done', 'stopped')),
  plan       jsonb NOT NULL,                    -- what each stage does and the condition to go on
  log        jsonb NOT NULL DEFAULT '[]',
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, repo_id) REFERENCES repository (tenant_id, id)
);

-- Host-key readiness: the client identities the server's log showed, and
-- when each was last seen before stage 1 and first seen after it. Never
-- the log lines.
CREATE TABLE rotation_client (
  tenant_id    uuid NOT NULL REFERENCES tenant (id),
  rotation_id  uuid NOT NULL,
  client_id    text NOT NULL,
  last_before  timestamptz,
  first_after  timestamptz,
  PRIMARY KEY (tenant_id, rotation_id, client_id),
  FOREIGN KEY (tenant_id, rotation_id) REFERENCES rotation (tenant_id, id)
);

-- Deploy keys as the last inventory found them.
CREATE TABLE deploy_key (
  tenant_id  uuid NOT NULL REFERENCES tenant (id),
  repo_id    bigint NOT NULL,
  key_id     bigint NOT NULL,                   -- GitHub's
  title      text NOT NULL,
  key_type   text NOT NULL,
  bits       int NOT NULL,
  read_only  boolean NOT NULL,
  status     text NOT NULL CHECK (status IN ('replace-now', 'replace', 'keep')),
  reason     text NOT NULL,
  checked_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, repo_id, key_id),
  FOREIGN KEY (tenant_id, repo_id) REFERENCES repository (tenant_id, id)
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
  FOREACH t IN ARRAY ARRAY['runner', 'canary', 'canary_window', 'canary_decision', 'rotation', 'rotation_client', 'deploy_key'] LOOP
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

