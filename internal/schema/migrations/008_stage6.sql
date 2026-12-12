-- Stage 6: deployment cells (S6.8), data-encryption keys as findings
-- (S6.2), SCIM (S6.5), the tenant audit log and its encrypted exports
-- (S6.6), customer-managed keys (S6.7), and the job kinds of data-key
-- migration (S6.3) and MTC delivery (S6.4).

-- A tenant's region becomes its cell: the shared us and eu deployments, or
-- a dedicated one (ded-<name>). Still fixed at creation by the Stage 5
-- trigger; every existing value passes, so no data changes.
ALTER TABLE tenant DROP CONSTRAINT tenant_region_check;
ALTER TABLE tenant ADD CONSTRAINT tenant_region_check CHECK (region ~ '^(us|eu|ded-[a-z0-9][a-z0-9-]{1,23})$');
ALTER TABLE region_directory DROP CONSTRAINT region_directory_region_check;
ALTER TABLE region_directory ADD CONSTRAINT region_directory_region_check CHECK (region ~ '^(us|eu|ded-[a-z0-9][a-z0-9-]{1,23})$');
ALTER TABLE deployment DROP CONSTRAINT deployment_region_check;
ALTER TABLE deployment ADD CONSTRAINT deployment_region_check CHECK (region ~ '^(us|eu|ded-[a-z0-9][a-z0-9-]{1,23})$');

ALTER TABLE job DROP CONSTRAINT job_kind_check;
ALTER TABLE job ADD CONSTRAINT job_kind_check CHECK (kind IN ('scan.repo', 'scan.cloud', 'plan.change', 'verify.run', 'pr.open',
  'probe.endpoint', 'evidence.close', 'tenant.purge',
  'runner.job', 'canary.window', 'rotation.stage', 'deploykey.replace',
  'evidence.sign', 'evidence.export', 'pki.step', 'planner.plan',
  'gitlab.connect', 'gitlab.scan', 'mr.open', 'resign.matrix', 'region.redeliver',
  'datakeys.plan', 'sops.rotate', 'audit.export', 'cmk.rewrap', 'mtc.alternate'));

-- Asymmetric data-encryption keys and committed ciphertexts are findings of
-- their own surface.
ALTER TABLE finding DROP CONSTRAINT finding_surface_check;
ALTER TABLE finding ADD CONSTRAINT finding_surface_check CHECK (surface IN ('cert', 'tls', 'ssh', 'token', 'pki', 'sign', 'data'));

-- SCIM. A tenant turns provisioning on by making a token; from then on its
-- directory decides who may sign in through the identity provider, and
-- membership of one group (by display name) makes a member.
CREATE TABLE scim_config (
  tenant_id    uuid PRIMARY KEY REFERENCES tenant (id),
  member_group text NOT NULL DEFAULT 'Autopilot members' CHECK (length(member_group) BETWEEN 1 AND 200),
  changed_by   text NOT NULL,
  changed_at   timestamptz NOT NULL DEFAULT now()
);

-- Bearer tokens, stored as SHA-256 only (shown once, as runner enrolment
-- tokens are).
CREATE TABLE scim_token (
  tenant_id    uuid NOT NULL REFERENCES tenant (id),
  token_sha256 bytea PRIMARY KEY CHECK (length(token_sha256) = 32),
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  last_used    timestamptz,
  revoked_at   timestamptz
);

CREATE TABLE scim_user (
  tenant_id   uuid NOT NULL REFERENCES tenant (id),
  id          text NOT NULL,
  user_name   text NOT NULL CHECK (length(user_name) BETWEEN 1 AND 320),
  external_id text,
  email       text,
  active      boolean NOT NULL DEFAULT true,
  version     int NOT NULL DEFAULT 1,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);
-- Alice@ and alice@ are one person: providers differ on this, the product
-- must not make two accounts.
CREATE UNIQUE INDEX scim_user_name ON scim_user (tenant_id, lower(user_name));

CREATE TABLE scim_group (
  tenant_id    uuid NOT NULL REFERENCES tenant (id),
  id           text NOT NULL,
  display_name text NOT NULL,
  members      text[] NOT NULL DEFAULT '{}',
  PRIMARY KEY (tenant_id, id)
);

-- API tokens: today only for reading the audit log. A token belongs to the
-- person who made it; deactivating that person (SCIM) revokes it.
CREATE TABLE api_token (
  tenant_id    uuid NOT NULL REFERENCES tenant (id),
  id           uuid NOT NULL DEFAULT gen_random_uuid(),
  token_sha256 bytea NOT NULL UNIQUE CHECK (length(token_sha256) = 32),
  name         text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  scope        text NOT NULL CHECK (scope IN ('audit:read')),
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  last_used    timestamptz,
  revoked_at   timestamptz,
  PRIMARY KEY (tenant_id, id)
);

-- The tenant audit log: the evidence chain's rules, a separate chain.
-- PostgreSQL refuses a gap, a wrong link or a wrong hash; the services may
-- insert but never update or delete (schema.AppendOnly).
CREATE TABLE audit_event (
  tenant_id uuid NOT NULL REFERENCES tenant (id),
  seq       bigint NOT NULL CHECK (seq >= 1),
  action    text NOT NULL,
  at        timestamptz NOT NULL,
  line      bytea NOT NULL,
  prev      bytea NOT NULL CHECK (length(prev) = 32),
  hash      bytea NOT NULL CHECK (length(hash) = 32),
  PRIMARY KEY (tenant_id, seq)
);

CREATE FUNCTION audit_link() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE last_seq bigint; last_hash bytea;
BEGIN
  SELECT seq, hash INTO last_seq, last_hash FROM audit_event
   WHERE tenant_id = NEW.tenant_id ORDER BY seq DESC LIMIT 1;
  IF last_seq IS NULL THEN
    last_seq := 0; last_hash := decode(repeat('00', 32), 'hex');
  END IF;
  IF NEW.seq <> last_seq + 1 OR NEW.prev <> last_hash OR NEW.hash <> sha256(NEW.prev || NEW.line) THEN
    RAISE EXCEPTION 'audit: event % does not extend the chain at %', NEW.seq, last_seq;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER audit_link BEFORE INSERT ON audit_event FOR EACH ROW EXECUTE FUNCTION audit_link();

CREATE TABLE audit_export (
  tenant_id  uuid NOT NULL REFERENCES tenant (id),
  from_seq   bigint NOT NULL,
  to_seq     bigint NOT NULL CHECK (to_seq >= from_seq),
  manifest   jsonb NOT NULL,
  object_key text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, from_seq)
);

-- Where exports go: the customer's post-quantum public key (X-Wing, 1,216
-- bytes), its bucket, the bucket's region, and the account that must own
-- it (sent as x-amz-expected-bucket-owner, so a bucket name taken by
-- someone else is never written to).
CREATE TABLE audit_recipient (
  tenant_id  uuid PRIMARY KEY REFERENCES tenant (id),
  public_key bytea NOT NULL CHECK (length(public_key) = 1216),
  bucket     text NOT NULL CHECK (bucket ~ '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$'), -- no dots: virtual-host TLS
  region     text NOT NULL CHECK (region ~ '^[a-z]{2}(-[a-z]+)+-[0-9]$'),
  account_id text NOT NULL CHECK (account_id ~ '^[0-9]{12}$'),
  added_by   text NOT NULL,
  added_at   timestamptz NOT NULL DEFAULT now()
);

-- Customer-managed keys. The customer's key policy names the worker role
-- directly and binds it to this tenant through the encryption context
-- (deploy/customer/cmk-key-policy.json), so no role is assumed. A key ARN,
-- never an alias: an alias can be repointed without the product noticing.
CREATE TABLE cmk_key (
  tenant_id  uuid PRIMARY KEY REFERENCES tenant (id),
  key_arn    text NOT NULL CHECK (key_arn ~ '^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f-]{36}$'),
  state      text NOT NULL DEFAULT 'ok' CHECK (state IN ('ok', 'unavailable')),
  changed_by text NOT NULL,
  changed_at timestamptz NOT NULL DEFAULT now()
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['scim_config', 'scim_user', 'scim_group', 'audit_event', 'audit_export', 'audit_recipient', 'cmk_key'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I
                      USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)
                      WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)', t);
  END LOOP;
END $$;

-- scim_token and api_token are read across tenants by their crossing
-- points below (a request carries a token, not a tenant), so, like
-- gitlab_connection in 007, they do not force row-level security on their
-- owner. The services' role is filtered either way.
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['scim_token', 'api_token'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I
                      USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)
                      WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)', t);
  END LOOP;
END $$;

-- Crossing point: a SCIM request names its tenant only through its token.
CREATE FUNCTION scim_token_tenant(p_hash bytea)
RETURNS uuid LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
  UPDATE scim_token SET last_used = now() WHERE token_sha256 = p_hash AND revoked_at IS NULL RETURNING tenant_id
$$;
REVOKE EXECUTE ON FUNCTION scim_token_tenant(bytea) FROM PUBLIC;

-- Crossing point: an API request likewise, for one scope.
CREATE FUNCTION api_token_tenant(p_hash bytea, p_scope text)
RETURNS TABLE (tenant_id uuid, token_id uuid) LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
  UPDATE api_token SET last_used = now() WHERE token_sha256 = p_hash AND scope = p_scope AND revoked_at IS NULL
  RETURNING api_token.tenant_id, api_token.id
$$;
REVOKE EXECUTE ON FUNCTION api_token_tenant(bytea, text) FROM PUBLIC;

-- The audit log goes only with the whole tenant, never by record, as the
-- evidence chain does (006): the same conditions, in one function the
-- services may call.
CREATE OR REPLACE FUNCTION purge_evidence(p_tenant uuid)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE n bigint;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM installation WHERE tenant_id = p_tenant) OR
     EXISTS (SELECT 1 FROM installation WHERE tenant_id = p_tenant AND deleted_at IS NULL) THEN
    RAISE EXCEPTION 'evidence: tenant % still has an installation', p_tenant;
  END IF;
  PERFORM set_config('app.tenant_id', p_tenant::text, true);
  DELETE FROM evidence_export WHERE tenant_id = p_tenant;
  DELETE FROM evidence_head WHERE tenant_id = p_tenant;
  DELETE FROM evidence_record WHERE tenant_id = p_tenant;
  GET DIAGNOSTICS n = ROW_COUNT;
  DELETE FROM audit_export WHERE tenant_id = p_tenant;
  DELETE FROM audit_event WHERE tenant_id = p_tenant;
  RETURN n;
END $$;
REVOKE EXECUTE ON FUNCTION purge_evidence(uuid) FROM PUBLIC;
