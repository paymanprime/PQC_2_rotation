-- Messages written by the self-check service, which holds no AWS
-- credentials, and sent by the alerts service, which alone may use SES. A
-- row is deleted in the transaction that sends it; a failed send is retried
-- with a growing delay, and dropped after a few attempts.
CREATE TABLE outbox (
  id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  email        text NOT NULL CHECK (email = lower(email)),
  subject      text NOT NULL,
  body         text NOT NULL,
  unsubscribe  text NOT NULL DEFAULT '',
  created_at   timestamptz NOT NULL DEFAULT now(),
  attempts     integer NOT NULL DEFAULT 0,
  next_attempt timestamptz NOT NULL DEFAULT now(),
  last_error   text NOT NULL DEFAULT ''
);
CREATE INDEX outbox_due ON outbox (next_attempt, id);
