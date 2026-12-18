-- The protection switch, connected tools, data subject requests and signed agreements.

CREATE TABLE clients_seen (
  workspace_id TEXT NOT NULL,
  client TEXT NOT NULL,
  surface TEXT NOT NULL,
  calls INTEGER NOT NULL DEFAULT 0,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, client)
);

-- No subject values are kept: only a keyed hash, so a repeat request can be matched.
CREATE TABLE subject_requests (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  subject_hash TEXT NOT NULL,
  records INTEGER NOT NULL DEFAULT 0,
  vaults INTEGER NOT NULL DEFAULT 0,
  actor TEXT,
  reference TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX subject_requests_ws ON subject_requests(workspace_id, created_at);

CREATE TABLE agreements (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  status TEXT NOT NULL,
  version TEXT NOT NULL,
  company TEXT NOT NULL,
  signer_name TEXT NOT NULL,
  signer_title TEXT,
  signer_email TEXT,
  notes TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX agreements_ws ON agreements(workspace_id);
