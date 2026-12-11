-- Stage 1 schema: watches and alerts for the self-check, shared rate
-- limits and opt-outs for every task, and the re-check queue. Applied in
-- one transaction by the migration task before a deploy (cmd/migrate),
-- which also records it in schema_migrations.

-- A visitor's request to be told about one name. The address is personal
-- data: unconfirmed watches are deleted after 7 days, stopped ones after 30.
CREATE TABLE watches (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  email           text NOT NULL CHECK (email = lower(email) AND position('@' in email) > 1 AND length(email) <= 254),
  host            text NOT NULL CHECK (host = lower(host) AND length(host) <= 253),
  created_at      timestamptz NOT NULL DEFAULT now(),
  confirmed_at    timestamptz,
  unsubscribed_at timestamptz,
  UNIQUE (email, host)
);
CREATE INDEX watches_active ON watches (host) WHERE confirmed_at IS NOT NULL AND unsubscribed_at IS NULL;

-- Results of the alerts service's hourly re-checks.
CREATE TABLE check_results (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  host       text NOT NULL,
  checked_at timestamptz NOT NULL,
  verdict    text NOT NULL CHECK (verdict IN ('pass','pass-with-warning','at-risk','incomplete','fail','not-valid-now','no-result')),
  pq         text NOT NULL DEFAULT 'unknown' CHECK (pq IN ('yes','no','mixed','unknown')),
  due_by     timestamptz,
  problem    text NOT NULL DEFAULT '',
  report     jsonb NOT NULL
);
CREATE INDEX check_results_latest ON check_results (host, checked_at DESC);

-- One row per alert ever sent. The primary key is the deduplication: an
-- insert that conflicts means the alert was already sent.
CREATE TABLE alerts_sent (
  watch_id bigint NOT NULL REFERENCES watches (id) ON DELETE CASCADE,
  kind     text   NOT NULL CHECK (kind IN ('changed','reminder')),
  period   text   NOT NULL,
  seq      bigint GENERATED ALWAYS AS IDENTITY,
  sent_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (watch_id, kind, period)
);

-- Domains whose owners asked not to be checked, with their subdomains.
CREATE TABLE optout_domains (
  domain   text PRIMARY KEY CHECK (domain = lower(domain)),
  added_at timestamptz NOT NULL DEFAULT now(),
  reason   text NOT NULL
);

-- Shared token buckets, replacing Stage 0's per-task limits.
CREATE TABLE rate_buckets (
  key        text PRIMARY KEY,
  tokens     double precision NOT NULL,
  updated_at timestamptz NOT NULL
);

-- take_token refills the bucket for the time elapsed and takes one token if
-- one is available. The row lock serialises concurrent callers.
CREATE FUNCTION take_token(p_key text, p_rate double precision, p_burst double precision, p_now timestamptz)
RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
  t double precision;
  u timestamptz;
BEGIN
  INSERT INTO rate_buckets (key, tokens, updated_at) VALUES (p_key, p_burst, p_now)
  ON CONFLICT (key) DO NOTHING;
  SELECT tokens, updated_at INTO t, u FROM rate_buckets WHERE key = p_key FOR UPDATE;
  t := least(p_burst, t + p_rate * greatest(0, extract(epoch FROM p_now - u)));
  UPDATE rate_buckets
     SET tokens = CASE WHEN t >= 1 THEN t - 1 ELSE t END,
         updated_at = greatest(u, p_now)
   WHERE key = p_key;
  RETURN t >= 1;
END $$;

-- Names the alerts service re-checks. A worker claims due names by moving
-- their next check forward, under SKIP LOCKED, so two workers (two tasks
-- during a deploy) never check the same name in the same hour.
CREATE TABLE recheck_queue (
  host       text PRIMARY KEY,
  next_check timestamptz NOT NULL
);
CREATE INDEX recheck_due ON recheck_queue (next_check);
