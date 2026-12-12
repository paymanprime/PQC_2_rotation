-- Stage 5: tenant regions (S5.6), GitLab connections (S5.2), single
-- sign-on (S5.3), Google Cloud signing findings (S5.5) and release
-- re-signing (S5.9).
--
-- The build plan said every tenant would carry a region from the start;
-- until now the tenant table had none. Every existing tenant is in us. A
-- tenant's region never changes in place: moving a tenant is an export
-- from one deployment and an import into another.

ALTER TABLE tenant ADD COLUMN region text NOT NULL DEFAULT 'us' CHECK (region IN ('us', 'eu'));

CREATE FUNCTION tenant_region_fixed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.region <> OLD.region THEN
    RAISE EXCEPTION 'tenant %: region is fixed at creation (% to % refused)', OLD.id, OLD.region, NEW.region;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER tenant_region_fixed BEFORE UPDATE OF region ON tenant FOR EACH ROW EXECUTE FUNCTION tenant_region_fixed();

-- Each region is its own deployment with its own database, and a
-- database belongs to one region for good: the region is set once (by the
-- migrate task, from AUTOPILOT_REGION) and every tenant created afterwards
-- takes it.
CREATE TABLE deployment (
  only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
  region   text NOT NULL CHECK (region IN ('us', 'eu')),
  set_at   timestamptz NOT NULL DEFAULT now()
);
CREATE FUNCTION deployment_fixed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'this database belongs to region % for good', OLD.region;
END $$;
CREATE TRIGGER deployment_fixed BEFORE UPDATE OR DELETE ON deployment FOR EACH ROW EXECUTE FUNCTION deployment_fixed();
CREATE FUNCTION deployment_region() RETURNS text LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT COALESCE((SELECT region FROM deployment), 'us')
$$;
ALTER TABLE tenant ALTER COLUMN region SET DEFAULT deployment_region();

-- The only data written across regions: which region an installation or
-- a tenant belongs to. Keys are 'github:<installation id>',
-- 'gitlab:<connection id>' and 'tenant:<tenant id>'.
CREATE TABLE region_directory (
  key        text PRIMARY KEY CHECK (key ~ '^(github|gitlab|tenant):[0-9a-f-]+$'),
  region     text NOT NULL CHECK (region IN ('us', 'eu')),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- Installations and tenants that exist before this migration belong to
-- this database's region; recorded so that, once a second region exists,
-- their events are not held as unknown.
INSERT INTO region_directory (key, region)
  SELECT 'github:' || id, deployment_region() FROM installation
  UNION ALL SELECT 'tenant:' || id, region FROM tenant
ON CONFLICT (key) DO NOTHING;

ALTER TABLE job DROP CONSTRAINT job_kind_check;
ALTER TABLE job ADD CONSTRAINT job_kind_check CHECK (kind IN ('scan.repo', 'scan.cloud', 'plan.change', 'verify.run', 'pr.open',
  'probe.endpoint', 'evidence.close', 'tenant.purge',
  'runner.job', 'canary.window', 'rotation.stage', 'deploykey.replace',
  'evidence.sign', 'evidence.export', 'pki.step', 'planner.plan',
  'gitlab.connect', 'gitlab.scan', 'mr.open', 'resign.matrix', 'region.redeliver'));

-- Asking GitHub to redeliver an installation's held events happens before
-- the installation has a tenant here, so that one kind of job has none.
ALTER TABLE job ALTER COLUMN tenant_id DROP NOT NULL;
ALTER TABLE job ADD CONSTRAINT job_tenant_check CHECK (tenant_id IS NOT NULL OR kind = 'region.redeliver');

-- Google Cloud signing keys and CAs are findings (surface 'sign'), and
-- GitLab projects are a source of their own.
ALTER TABLE finding DROP CONSTRAINT finding_surface_check;
ALTER TABLE finding ADD CONSTRAINT finding_surface_check CHECK (surface IN ('cert', 'tls', 'ssh', 'token', 'pki', 'sign'));
ALTER TABLE finding DROP CONSTRAINT finding_source_check;
ALTER TABLE finding ADD CONSTRAINT finding_source_check CHECK (source IN ('repo', 'aws', 'gitlab'));

-- A GitLab group (or project) the tenant connected. The token is stored
-- sealed (AES-256-GCM under a data key the services hold, with the
-- tenant and connection as associated data), never in plain text: the web
-- tier, which has no AWS role, seals it when the person pastes it.
CREATE TABLE gitlab_connection (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES tenant (id),
  base_url      text NOT NULL CHECK (base_url ~ '^https://[^/]+/api/v4$'),
  namespace     text NOT NULL CHECK (namespace ~ '^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$'), -- group or project path
  kind          text NOT NULL CHECK (kind IN ('oauth', 'group_token', 'project_token')),
  token_sealed  bytea NOT NULL,
  hook_sealed   bytea,                       -- the webhook secret token the product registered
  signing_sealed bytea,                      -- a signing token the customer set on the hooks, if any
  ca_pem        text,                        -- a self-managed instance's private CA
  expires_at    timestamptz,                 -- tokens expire; the board warns 30 days ahead
  state         text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'connected', 'failed', 'removed')),
  note          text NOT NULL DEFAULT '',
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, base_url, namespace)
);

-- A project the connection reaches: GitLab's counterpart of repository.
CREATE TABLE gitlab_project (
  tenant_id        uuid NOT NULL REFERENCES tenant (id),
  id               bigint NOT NULL,            -- GitLab's project id
  connection_id    uuid NOT NULL REFERENCES gitlab_connection (id),
  path             text NOT NULL,              -- path_with_namespace
  default_branch   text NOT NULL DEFAULT 'main',
  web_url          text NOT NULL,
  hook_id          bigint,
  last_scanned_sha text,
  removed_at       timestamptz,
  PRIMARY KEY (tenant_id, id)
);

-- Each GitLab delivery is processed once: webhook-id (or, for a hook with
-- only a secret token, X-Gitlab-Event-UUID) is stable across retries.
CREATE TABLE gitlab_delivery (
  webhook_id  text PRIMARY KEY,
  received_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sso_connection (
  tenant_id       uuid PRIMARY KEY REFERENCES tenant (id),
  issuer          text NOT NULL CHECK (issuer ~ '^https://'),
  client_id       text NOT NULL,
  secret_sealed   bytea NOT NULL,
  allowed_domains text[] NOT NULL CHECK (cardinality(allowed_domains) > 0),
  enforced        boolean NOT NULL DEFAULT false, -- when true, GitHub sign-in no longer opens the tenant
  changed_by      text NOT NULL,
  changed_at      timestamptz NOT NULL DEFAULT now()
);

-- A person is (issuer, subject), never an e-mail address alone. The first
-- sign-in joins as a viewer; a member grants more.
CREATE TABLE sso_identity (
  tenant_id  uuid NOT NULL REFERENCES tenant (id),
  issuer     text NOT NULL,
  subject    text NOT NULL,
  email      text NOT NULL,
  role       text NOT NULL DEFAULT 'viewer' CHECK (role IN ('viewer', 'member')),
  first_login timestamptz NOT NULL DEFAULT now(),
  last_login timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, issuer, subject)
);

-- A sign-in between redirect and callback, kept server-side so the state
-- is used once, bound to the browser that started it.
CREATE TABLE sso_pending (
  state_hash   bytea PRIMARY KEY CHECK (length(state_hash) = 32),
  tenant_id    uuid NOT NULL REFERENCES tenant (id),
  browser_hash bytea NOT NULL CHECK (length(browser_hash) = 32),
  nonce        text NOT NULL,
  verifier     text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  used_at      timestamptz
);

CREATE TABLE resign_release (
  tenant_id  uuid NOT NULL REFERENCES tenant (id),
  id         uuid NOT NULL DEFAULT gen_random_uuid(),
  name       text NOT NULL,
  envelope   jsonb NOT NULL,                -- the DSSE envelope as submitted
  keys       jsonb NOT NULL,                -- the public keys the consumers trust
  subjects   jsonb NOT NULL DEFAULT '{}',   -- artifact name -> SHA-256, from the statement
  matrix     jsonb,                         -- which verifiers accepted it, once run
  alert      text,                          -- a signature present that does not verify
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);

-- gitlab_connection and sso_connection are read across tenants by the
-- crossing points below (the webhook endpoint knows a connection, not its
-- tenant; GitHub sign-in must see which tenants enforce single sign-on),
-- so, like tenant and installation in 003, they do not force row-level
-- security on their owner. The services' role is filtered either way.
ALTER TABLE gitlab_connection ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON gitlab_connection
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
ALTER TABLE sso_connection ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON sso_connection
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
ALTER TABLE sso_pending ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON sso_pending
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['gitlab_project', 'sso_identity', 'resign_release'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I
                      USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)
                      WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)', t);
  END LOOP;
END $$;

-- Crossing point: a GitLab webhook names its connection in the URL.
CREATE FUNCTION gitlab_connection_tenant(p_id uuid)
RETURNS uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT tenant_id FROM gitlab_connection WHERE id = p_id AND state <> 'removed'
$$;
REVOKE EXECUTE ON FUNCTION gitlab_connection_tenant(uuid) FROM PUBLIC;

-- Crossing point: the sign-in callback knows a state, not a tenant. A
-- pending sign-in is taken once, by the browser that started it, within
-- ten minutes.
CREATE FUNCTION sso_take_pending(p_state bytea, p_browser bytea)
RETURNS TABLE (tenant_id uuid, nonce text, verifier text, created_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
  UPDATE sso_pending p SET used_at = now()
   WHERE p.state_hash = p_state AND p.browser_hash = p_browser AND p.used_at IS NULL
     AND p.created_at > now() - interval '10 minutes'
  RETURNING p.tenant_id, p.nonce, p.verifier, p.created_at
$$;
REVOKE EXECUTE ON FUNCTION sso_take_pending(bytea, bytea) FROM PUBLIC;

-- GitHub sign-in no longer opens a tenant whose members must use its
-- identity provider.
CREATE OR REPLACE FUNCTION tenants_for_user(p_user bigint, p_login text, p_installations bigint[])
RETURNS TABLE (tenant_id uuid, name text) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
#variable_conflict use_column
BEGIN
  INSERT INTO app_user (id, login) VALUES (p_user, p_login) ON CONFLICT (id) DO UPDATE SET login = EXCLUDED.login;
  RETURN QUERY
    WITH ts AS (
      SELECT DISTINCT i.tenant_id FROM installation i
       WHERE i.id = ANY (p_installations) AND i.deleted_at IS NULL AND i.suspended_at IS NULL
         AND NOT EXISTS (SELECT 1 FROM sso_connection s WHERE s.tenant_id = i.tenant_id AND s.enforced)
    ), ins AS (
      INSERT INTO membership (tenant_id, user_id) SELECT ts.tenant_id, p_user FROM ts
      ON CONFLICT (tenant_id, user_id) DO UPDATE SET seen_at = now()
    )
    SELECT t.id, t.name FROM tenant t JOIN ts ON ts.tenant_id = t.id WHERE t.deleted_at IS NULL ORDER BY t.name;
END $$;
