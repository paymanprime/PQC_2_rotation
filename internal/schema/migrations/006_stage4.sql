-- Stage 4: the evidence chain (S4.4), PKI moves (S4.1, S4.2) and the
-- planner (S2.9). The chain is checked by the database itself: a record is
-- accepted only if its sequence number follows the tenant's last one and
-- its hash is SHA-256(previous hash || canonical bytes). The application
-- role may insert but never update or delete (schema.SetAppRole revokes
-- both after every migration run).

ALTER TABLE job DROP CONSTRAINT job_kind_check;
ALTER TABLE job ADD CONSTRAINT job_kind_check CHECK (kind IN ('scan.repo', 'scan.cloud', 'plan.change', 'verify.run', 'pr.open',
  'probe.endpoint', 'evidence.close', 'tenant.purge',
  'runner.job', 'canary.window', 'rotation.stage', 'deploykey.replace',
  'evidence.sign', 'evidence.export', 'pki.step', 'planner.plan'));

-- A CA in a repository whose key is not post-quantum is a finding.
ALTER TABLE finding DROP CONSTRAINT finding_surface_check;
ALTER TABLE finding ADD CONSTRAINT finding_surface_check CHECK (surface IN ('cert', 'tls', 'ssh', 'token', 'pki'));

CREATE TABLE evidence_record (
  tenant_id uuid NOT NULL REFERENCES tenant (id),
  seq       bigint NOT NULL CHECK (seq >= 1),
  kind      text NOT NULL,
  ref       text NOT NULL,                        -- what the record is about, once: a retried job finds it written
  at        timestamptz NOT NULL,
  line      bytea NOT NULL,                       -- RFC 8785 canonical JSON of the record
  prev      bytea NOT NULL CHECK (length(prev) = 32),
  hash      bytea NOT NULL CHECK (length(hash) = 32),
  PRIMARY KEY (tenant_id, seq),
  UNIQUE (tenant_id, ref)
);

CREATE FUNCTION evidence_link() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE last_seq bigint; last_hash bytea;
BEGIN
  SELECT seq, hash INTO last_seq, last_hash FROM evidence_record
   WHERE tenant_id = NEW.tenant_id ORDER BY seq DESC LIMIT 1;
  -- No lock needed: two writers that both read seq n both insert n + 1,
  -- and the primary key lets only one of them commit.
  IF last_seq IS NULL THEN
    last_seq := 0; last_hash := decode(repeat('00', 32), 'hex');
  END IF;
  IF NEW.seq <> last_seq + 1 THEN
    RAISE EXCEPTION 'evidence: sequence % does not follow %', NEW.seq, last_seq;
  END IF;
  IF NEW.prev <> last_hash THEN
    RAISE EXCEPTION 'evidence: record % does not link to record %', NEW.seq, last_seq;
  END IF;
  IF NEW.hash <> sha256(NEW.prev || NEW.line) THEN
    RAISE EXCEPTION 'evidence: hash of record % is not SHA-256(prev || line)', NEW.seq;
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER evidence_link BEFORE INSERT ON evidence_record FOR EACH ROW EXECUTE FUNCTION evidence_link();

-- The public halves of the keys that sign heads. Not tenant data: every
-- tenant's heads are signed with the same two keys, and the web tier,
-- which has no AWS credentials, reads them from here to build an export.
CREATE TABLE evidence_key (
  fingerprint text PRIMARY KEY CHECK (fingerprint ~ '^[0-9a-f]{64}$'), -- SHA-256 of the SubjectPublicKeyInfo
  alg         text NOT NULL CHECK (alg IN ('ECDSA-P384', 'ML-DSA-65')),
  kms_key     text NOT NULL,
  pem         text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE evidence_head (
  tenant_id uuid NOT NULL REFERENCES tenant (id),
  seq       bigint NOT NULL,
  hash      bytea NOT NULL CHECK (length(hash) = 32),
  at        timestamptz NOT NULL,
  sig_p384  bytea NOT NULL,
  sig_mldsa bytea NOT NULL CHECK (length(sig_mldsa) = 3309),
  key_p384  text NOT NULL REFERENCES evidence_key (fingerprint),
  key_mldsa text NOT NULL REFERENCES evidence_key (fingerprint),
  PRIMARY KEY (tenant_id, at)
);

-- Exports written to the evidence bucket (Object Lock, governance mode).
CREATE TABLE evidence_export (
  tenant_id    uuid NOT NULL REFERENCES tenant (id),
  id           uuid NOT NULL DEFAULT gen_random_uuid(),
  head_at      timestamptz NOT NULL,
  seq          bigint NOT NULL,
  object_key   text NOT NULL,
  bytes        bigint NOT NULL,
  requested_by text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, head_at) REFERENCES evidence_head (tenant_id, at)
);

-- The PKI graph of each repository, from its last scan.
CREATE TABLE pki_graph (
  tenant_id  uuid NOT NULL REFERENCES tenant (id),
  repo_id    bigint NOT NULL,
  sha        text NOT NULL,
  graph      jsonb NOT NULL,
  scanned_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, repo_id),
  FOREIGN KEY (tenant_id, repo_id) REFERENCES repository (tenant_id, id)
);

-- One move to a new root or issuer: the playbook's state, with every
-- acceptance record behind a gate.
CREATE TABLE pki_plan (
  tenant_id  uuid NOT NULL REFERENCES tenant (id),
  id         uuid NOT NULL DEFAULT gen_random_uuid(),
  step       int NOT NULL CHECK (step BETWEEN 1 AND 6),
  plan       jsonb NOT NULL,          -- channels, workloads, acceptances, switch time, L, W, S
  new_pem    text,                    -- the new CA certificate, once recorded (step 1)
  prs        jsonb NOT NULL DEFAULT '[]', -- pull requests the steps opened
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);

-- Acceptance of an ML-DSA test hierarchy by each relying party, recorded
-- before a move: pki.Choose proposes ML-DSA only when every workload has
-- one that passed.
CREATE TABLE pki_readiness (
  tenant_id uuid NOT NULL REFERENCES tenant (id),
  workload  text NOT NULL,             -- owner/repo#id, as the PKI page names it
  ok        boolean NOT NULL,
  through   text NOT NULL CHECK (through IN ('running-process', 'fresh-process', 'lab')),
  detail    text NOT NULL DEFAULT '' CHECK (length(detail) <= 500),
  set_by    text NOT NULL,
  set_at    timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, workload)
);

-- The planner sends customer code to a model provider, so it is off until
-- a person of the tenant turns it on; who did, and when, is also a record
-- in the evidence chain.
CREATE TABLE planner_setting (
  tenant_id  uuid PRIMARY KEY REFERENCES tenant (id),
  enabled    boolean NOT NULL,
  changed_by text NOT NULL,
  changed_at timestamptz NOT NULL
);

-- Every model call the gateway made: provider, prompt version, tokens,
-- latency, refusal and redactions. Never the prompt or the answer.
CREATE TABLE planner_call (
  tenant_id     uuid NOT NULL REFERENCES tenant (id),
  id            bigserial,
  at            timestamptz NOT NULL,
  provider      text NOT NULL,
  prompt        text NOT NULL,
  input_tokens  int NOT NULL,
  output_tokens int NOT NULL,
  latency_ms    int NOT NULL,
  refused       boolean NOT NULL,
  error         text,
  redactions    int NOT NULL,
  PRIMARY KEY (tenant_id, id)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['evidence_record', 'evidence_head', 'evidence_export', 'pki_graph', 'pki_plan', 'pki_readiness', 'planner_setting', 'planner_call'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I
                      USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)
                      WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)', t);
  END LOOP;
END $$;

-- Crossing point: the daily signing run needs every tenant, and the
-- services' role sees only the tenant it set.
CREATE FUNCTION tenants_for_signing()
RETURNS SETOF uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT id FROM tenant WHERE deleted_at IS NULL ORDER BY id
$$;
REVOKE EXECUTE ON FUNCTION tenants_for_signing() FROM PUBLIC;

-- Crossing point: the services may not delete evidence. A tenant's chain
-- goes only with the tenant, once every installation is deleted. Exports
-- already in the bucket are removed by an operator with the Object Lock
-- bypass permission, which CloudTrail records.
CREATE FUNCTION purge_evidence(p_tenant uuid)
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
  RETURN n;
END $$;
REVOKE EXECUTE ON FUNCTION purge_evidence(uuid) FROM PUBLIC;
