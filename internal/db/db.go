// Package db opens the embedded SQLite database and applies migrations.
package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

var migrations = []string{`
CREATE TABLE users(
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL DEFAULT '',
  pw_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE orgs(
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  personal INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE members(
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(org_id, user_id)
);
CREATE TABLE invites(
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  email TEXT NOT NULL COLLATE NOCASE,
  role TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  invited_by TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE projects(
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  slug TEXT NOT NULL,
  repo_url TEXT NOT NULL DEFAULT '',
  wrapped_dek BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE(org_id, slug)
);
CREATE TABLE services(
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  path TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  UNIQUE(project_id, name)
);
CREATE TABLE environments(
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  slug TEXT NOT NULL,
  name TEXT NOT NULL,
  read_role TEXT NOT NULL DEFAULT 'viewer',
  write_role TEXT NOT NULL DEFAULT 'member',
  position INTEGER NOT NULL DEFAULT 0,
  UNIQUE(project_id, slug)
);
CREATE TABLE secrets(
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  env_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  service_id TEXT NOT NULL DEFAULT '',
  key TEXT NOT NULL,
  value BLOB NOT NULL,
  version INTEGER NOT NULL,
  updated_by TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL,
  UNIQUE(env_id, service_id, key)
);
CREATE TABLE secret_versions(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  env_id TEXT NOT NULL,
  service_id TEXT NOT NULL DEFAULT '',
  key TEXT NOT NULL,
  version INTEGER NOT NULL,
  value BLOB,
  action TEXT NOT NULL,
  by_user TEXT NOT NULL DEFAULT '',
  at INTEGER NOT NULL
);
CREATE INDEX idx_versions ON secret_versions(env_id, service_id, key, version);
CREATE TABLE tokens(
  id TEXT PRIMARY KEY,
  hash TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  name TEXT NOT NULL DEFAULT '',
  user_id TEXT NOT NULL DEFAULT '',
  project_id TEXT NOT NULL DEFAULT '',
  env_id TEXT NOT NULL DEFAULT '',
  service_id TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  last_used INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_tokens_project ON tokens(project_id);
CREATE TABLE audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  org_id TEXT NOT NULL DEFAULT '',
  project_id TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  at INTEGER NOT NULL
);
CREATE INDEX idx_audit_org ON audit(org_id, id DESC);
`, `
CREATE TABLE identities(
  provider TEXT NOT NULL,
  provider_id TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  login TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  PRIMARY KEY(provider, provider_id)
);
CREATE INDEX idx_identities_user ON identities(user_id);
CREATE TABLE integrations(
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL UNIQUE REFERENCES projects(id) ON DELETE CASCADE,
  kind TEXT NOT NULL DEFAULT 'github',
  repo TEXT NOT NULL,
  token_enc BLOB NOT NULL,
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE TABLE sync_targets(
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  env_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  service_id TEXT NOT NULL DEFAULT '',
  gh_environment TEXT NOT NULL DEFAULT '',
  prefix TEXT NOT NULL DEFAULT '',
  auto INTEGER NOT NULL DEFAULT 1,
  synced_keys TEXT NOT NULL DEFAULT '[]',
  last_sync_at INTEGER NOT NULL DEFAULT 0,
  last_status TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_targets_project ON sync_targets(project_id, env_id);
`, `
ALTER TABLE users ADD COLUMN totp_secret BLOB;
ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN totp_last INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN recovery_codes TEXT NOT NULL DEFAULT '[]';
ALTER TABLE environments ADD COLUMN approval INTEGER NOT NULL DEFAULT 0;
CREATE TABLE resets(
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);
CREATE TABLE webhooks(
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  host TEXT NOT NULL,
  config_enc BLOB NOT NULL,
  last_status TEXT NOT NULL DEFAULT '',
  last_at INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE change_requests(
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  env_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  service_id TEXT NOT NULL DEFAULT '',
  payload BLOB NOT NULL,
  summary TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  reviewed_by TEXT NOT NULL DEFAULT '',
  reviewed_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_changes_project ON change_requests(project_id, status);
`, `
-- dev -> stage -> main is the standard flow. Values are bound to the environment's id, so renaming is safe,
-- and the old names keep working as aliases (server.envAliases).
UPDATE environments SET slug='dev', name='Dev' WHERE slug='development' AND NOT EXISTS(SELECT 1 FROM environments e WHERE e.project_id=environments.project_id AND e.slug='dev');
UPDATE environments SET slug='stage', name='Stage' WHERE slug='staging' AND NOT EXISTS(SELECT 1 FROM environments e WHERE e.project_id=environments.project_id AND e.slug='stage');
UPDATE environments SET slug='main', name='Main' WHERE slug='production' AND NOT EXISTS(SELECT 1 FROM environments e WHERE e.project_id=environments.project_id AND e.slug='main');
`, `
-- v0.3: organization administration.
ALTER TABLE users ADD COLUMN server_admin INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0; -- an identity provider or an e-mailed link proved it
UPDATE users SET email_verified=1 WHERE id IN (SELECT user_id FROM identities);
UPDATE users SET server_admin=1 WHERE rowid=(SELECT MIN(rowid) FROM users); -- the account that set the server up
ALTER TABLE orgs ADD COLUMN policy TEXT NOT NULL DEFAULT '{}';
ALTER TABLE members ADD COLUMN last_active INTEGER NOT NULL DEFAULT 0;
ALTER TABLE members ADD COLUMN invited_by TEXT NOT NULL DEFAULT '';     -- user id
ALTER TABLE invites ADD COLUMN emailed INTEGER NOT NULL DEFAULT 0;       -- only the invited person has seen the link
ALTER TABLE invites ADD COLUMN extra TEXT NOT NULL DEFAULT '{}';      -- project roles and groups given on joining
ALTER TABLE tokens ADD COLUMN method TEXT NOT NULL DEFAULT '';      -- how the person signed in: password | github | sso
ALTER TABLE tokens ADD COLUMN mfa INTEGER NOT NULL DEFAULT 0;       -- a second factor was checked for this session
ALTER TABLE tokens ADD COLUMN allowed_ips TEXT NOT NULL DEFAULT '';
ALTER TABLE tokens ADD COLUMN last_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE tokens ADD COLUMN owner_id TEXT NOT NULL DEFAULT '';         -- who answers for a service token
UPDATE tokens SET owner_id=COALESCE((SELECT id FROM users WHERE email=tokens.created_by),'') WHERE kind='service';
ALTER TABLE webhooks ADD COLUMN created_by TEXT NOT NULL DEFAULT '';
ALTER TABLE change_requests ADD COLUMN user_id TEXT NOT NULL DEFAULT '';
ALTER TABLE change_requests ADD COLUMN base TEXT NOT NULL DEFAULT '{}';   -- versions the author's change was written against
ALTER TABLE change_requests ADD COLUMN note TEXT NOT NULL DEFAULT '';
ALTER TABLE change_requests ADD COLUMN review_note TEXT NOT NULL DEFAULT '';
UPDATE change_requests SET user_id=COALESCE((SELECT id FROM users WHERE email=change_requests.created_by),'');
CREATE INDEX idx_tokens_user ON tokens(user_id);
CREATE INDEX idx_tokens_expiry ON tokens(expires_at);

-- people and what they can reach
CREATE TABLE groups(
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  name TEXT NOT NULL COLLATE NOCASE,
  external TEXT NOT NULL DEFAULT '',                                -- group name sent by single sign-on
  created_at INTEGER NOT NULL,
  UNIQUE(org_id, name)
);
CREATE TABLE group_members(
  group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  source TEXT NOT NULL DEFAULT 'manual',                            -- manual | sso
  PRIMARY KEY(group_id, user_id)
) WITHOUT ROWID;
CREATE INDEX idx_group_members_user ON group_members(user_id);
CREATE TABLE project_access(
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  subject_kind TEXT NOT NULL,                                       -- user | group
  subject_id TEXT NOT NULL,
  role TEXT NOT NULL,
  PRIMARY KEY(project_id, subject_kind, subject_id)
) WITHOUT ROWID;
CREATE INDEX idx_project_access_subject ON project_access(subject_kind, subject_id);
CREATE TABLE grants(
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  env_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  level TEXT NOT NULL,                                              -- read | write
  reason TEXT NOT NULL DEFAULT '',
  hours INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',                           -- pending | active | denied | revoked
  emergency INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  decided_by TEXT NOT NULL DEFAULT '',
  decided_at INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_grants_user ON grants(user_id, project_id, status);
CREATE INDEX idx_grants_org ON grants(org_id, status);

-- projects: restricted access and a trash can
ALTER TABLE projects ADD COLUMN restricted INTEGER NOT NULL DEFAULT 0;
ALTER TABLE projects ADD COLUMN deleted_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE projects ADD COLUMN deleted_by TEXT NOT NULL DEFAULT '';
ALTER TABLE projects ADD COLUMN old_slug TEXT NOT NULL DEFAULT '';
ALTER TABLE environments ADD COLUMN deleted_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE environments ADD COLUMN deleted_by TEXT NOT NULL DEFAULT '';
ALTER TABLE environments ADD COLUMN old_slug TEXT NOT NULL DEFAULT '';
ALTER TABLE services ADD COLUMN deleted_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE services ADD COLUMN deleted_by TEXT NOT NULL DEFAULT '';
ALTER TABLE services ADD COLUMN old_name TEXT NOT NULL DEFAULT '';

-- GitHub sync: work that survives a restart, and only what changed is sent
ALTER TABLE sync_targets ADD COLUMN dirty INTEGER NOT NULL DEFAULT 0;     -- 1 = waiting, 2 = running, 3 = waiting and everything is sent again
ALTER TABLE sync_targets ADD COLUMN retry_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sync_targets ADD COLUMN fails INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sync_targets ADD COLUMN sent TEXT NOT NULL DEFAULT '{}';      -- secret name -> keyed hash of the value GitHub has
ALTER TABLE sync_targets ADD COLUMN created_by TEXT NOT NULL DEFAULT '';
ALTER TABLE integrations ADD COLUMN token_at INTEGER NOT NULL DEFAULT 0;  -- when the token was last replaced
UPDATE integrations SET token_at=created_at;
ALTER TABLE sync_targets ADD COLUMN skipped TEXT NOT NULL DEFAULT '{}';   -- variable -> why it was not sent
ALTER TABLE sync_targets ADD COLUMN removing INTEGER NOT NULL DEFAULT 0;  -- 1 = delete what envx created in GitHub, then the target
ALTER TABLE integrations ADD COLUMN removing INTEGER NOT NULL DEFAULT 0;  -- 1 = disconnected, kept until its targets are cleaned up
ALTER TABLE integrations ADD COLUMN repo_id INTEGER NOT NULL DEFAULT 0;   -- GitHub's number for the repository; names can be reused

-- variables: notes and rotation
ALTER TABLE secrets ADD COLUMN note TEXT NOT NULL DEFAULT '';
ALTER TABLE secrets ADD COLUMN rotate_days INTEGER NOT NULL DEFAULT 0;
ALTER TABLE secrets ADD COLUMN due_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE secrets ADD COLUMN flagged TEXT NOT NULL DEFAULT '';    -- why this value should be replaced
CREATE INDEX idx_secrets_project ON secrets(project_id);
CREATE INDEX idx_secrets_due ON secrets(due_at) WHERE due_at>0;
CREATE INDEX idx_versions_project ON secret_versions(project_id);

-- analytics: small counters instead of scanning the audit log
CREATE TABLE usage_daily(
  org_id TEXT NOT NULL,
  project_id TEXT NOT NULL,
  env_id TEXT NOT NULL,
  day INTEGER NOT NULL,                                             -- days since 1970, UTC
  kind TEXT NOT NULL,                                               -- pull | view | change
  who TEXT NOT NULL,                                                -- human | machine
  n INTEGER NOT NULL,
  PRIMARY KEY(org_id, day, project_id, env_id, kind, who)
) WITHOUT ROWID;
CREATE TABLE reads(                                                 -- who has seen which scope, and when last
  env_id TEXT NOT NULL,
  service_id TEXT NOT NULL,
  subject TEXT NOT NULL,                                            -- user id, or token:<id>
  first_at INTEGER NOT NULL,
  last_at INTEGER NOT NULL,
  n INTEGER NOT NULL,
  PRIMARY KEY(env_id, service_id, subject)
) WITHOUT ROWID;
CREATE INDEX idx_reads_subject ON reads(subject);

-- audit: who exactly, a tamper-evident seal, and delivery to other systems
ALTER TABLE audit ADD COLUMN actor_id TEXT NOT NULL DEFAULT '';
ALTER TABLE audit ADD COLUMN project TEXT NOT NULL DEFAULT '';           -- project name at the time, readable after deletion
UPDATE audit SET project=COALESCE((SELECT slug FROM projects WHERE id=audit.project_id),'') WHERE project_id<>'';
UPDATE audit SET actor_id=COALESCE((SELECT id FROM users WHERE email=audit.actor),'');
ALTER TABLE audit ADD COLUMN seal TEXT NOT NULL DEFAULT '';
ALTER TABLE audit ADD COLUMN reads INTEGER NOT NULL DEFAULT 0;           -- 1 = somebody only looked; its own seal chain and retention
UPDATE audit SET reads=1 WHERE action IN ('secrets.pull','secrets.view','secrets.history','change.view');
CREATE INDEX idx_audit_changes ON audit(org_id, id DESC) WHERE reads=0;
CREATE INDEX idx_audit_actor ON audit(org_id, actor_id, id DESC);
CREATE INDEX idx_audit_project ON audit(project_id, id DESC);
CREATE TABLE audit_heads(
  org_id TEXT NOT NULL,
  reads INTEGER NOT NULL,
  anchor TEXT NOT NULL DEFAULT '',                                  -- seal of the newest event removed by retention
  head TEXT NOT NULL DEFAULT '',                                     -- seal of the newest event
  PRIMARY KEY(org_id, reads)
) WITHOUT ROWID;
CREATE TABLE org_hooks(
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,                                               -- alerts | audit
  name TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL,
  config_enc BLOB NOT NULL,
  cursor INTEGER NOT NULL DEFAULT 0,
  fails INTEGER NOT NULL DEFAULT 0,
  retry_at INTEGER NOT NULL DEFAULT 0,
  last_status TEXT NOT NULL DEFAULT '',
  last_at INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
ALTER TABLE org_hooks ADD COLUMN changes_only INTEGER NOT NULL DEFAULT 0;  -- an audit stream without the events where somebody only looked
ALTER TABLE org_hooks ADD COLUMN lost INTEGER NOT NULL DEFAULT 0;          -- events that retention removed before they could be delivered
ALTER TABLE org_hooks ADD COLUMN failing_since INTEGER NOT NULL DEFAULT 0; -- first failure since the last success
ALTER TABLE org_hooks ADD COLUMN last_error TEXT NOT NULL DEFAULT '';      -- stays visible after a later delivery worked
ALTER TABLE org_hooks ADD COLUMN last_error_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE webhooks ADD COLUMN name TEXT NOT NULL DEFAULT '';
ALTER TABLE webhooks ADD COLUMN failing_since INTEGER NOT NULL DEFAULT 0;
ALTER TABLE webhooks ADD COLUMN last_error TEXT NOT NULL DEFAULT '';
ALTER TABLE webhooks ADD COLUMN last_error_at INTEGER NOT NULL DEFAULT 0;

-- CI without stored tokens (OpenID Connect)
CREATE TABLE trusts(
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,                                            -- repository, for GitHub and GitLab
  ref TEXT NOT NULL DEFAULT '',                                     -- branch or environment pattern
  pinned_id TEXT NOT NULL DEFAULT '',                               -- repository id seen first; a re-created repo doesn't match
  env_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  service_id TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  last_used INTEGER NOT NULL DEFAULT 0,
  provider TEXT NOT NULL DEFAULT '',                                -- github | gitlab | custom
  host TEXT NOT NULL DEFAULT ''                                     -- the name this server had when it was set up
);
CREATE INDEX idx_trusts_project ON trusts(project_id);

-- a developer's own value for a variable; never used by CI, sync or promote
CREATE TABLE personal_values(
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  env_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  service_id TEXT NOT NULL DEFAULT '',
  key TEXT NOT NULL,
  value BLOB NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(user_id, env_id, service_id, key)
) WITHOUT ROWID;
CREATE INDEX idx_personal_project ON personal_values(project_id);

-- access reviews: a snapshot of who can reach what, and what was decided about each line
CREATE TABLE reviews(
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',                              -- open | done
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  done_by TEXT NOT NULL DEFAULT '',
  done_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE review_items(
  id TEXT PRIMARY KEY,
  review_id TEXT NOT NULL REFERENCES reviews(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,                                               -- member | invite | token | trust
  subject_id TEXT NOT NULL,
  label TEXT NOT NULL,
  access TEXT NOT NULL,                                             -- JSON snapshot
  flags TEXT NOT NULL DEFAULT '[]',
  decision TEXT NOT NULL DEFAULT '',                                -- '' | keep | remove
  note TEXT NOT NULL DEFAULT '',
  decided_by TEXT NOT NULL DEFAULT '',
  decided_at INTEGER NOT NULL DEFAULT 0,
  outcome TEXT NOT NULL DEFAULT ''                                  -- what finishing the review did
);
CREATE INDEX idx_review_items ON review_items(review_id);

-- server-wide settings; values are encrypted with the master key
CREATE TABLE settings(
  key TEXT PRIMARY KEY,
  value BLOB NOT NULL,
  updated_at INTEGER NOT NULL
) WITHOUT ROWID;

-- start the analytics from what the audit log already knows
INSERT INTO usage_daily(org_id,project_id,env_id,day,kind,who,n)
  SELECT a.org_id,a.project_id,e.id,a.at/86400,
    CASE a.action WHEN 'secrets.pull' THEN 'pull' WHEN 'secrets.view' THEN 'view' ELSE 'change' END,
    CASE WHEN a.actor LIKE 'token:%' THEN 'machine' ELSE 'human' END, COUNT(*)
  FROM audit a JOIN environments e ON e.project_id=a.project_id AND e.slug=CASE substr(a.target,1,instr(a.target,'/')-1)
    WHEN 'development' THEN 'dev' WHEN 'staging' THEN 'stage' WHEN 'production' THEN 'main' ELSE substr(a.target,1,instr(a.target,'/')-1) END
  WHERE a.action IN ('secrets.pull','secrets.view','secrets.update','secrets.import','secrets.rollback')
  GROUP BY 1,2,3,4,5,6;
INSERT INTO reads(env_id,service_id,subject,first_at,last_at,n)
  SELECT e.id,COALESCE(s.id,''),u.id,MIN(a.at),MAX(a.at),COUNT(*)
  FROM audit a JOIN environments e ON e.project_id=a.project_id AND e.slug=CASE substr(a.target,1,instr(a.target,'/')-1)
    WHEN 'development' THEN 'dev' WHEN 'staging' THEN 'stage' WHEN 'production' THEN 'main' ELSE substr(a.target,1,instr(a.target,'/')-1) END
  JOIN users u ON u.id=a.actor_id
  LEFT JOIN services s ON s.project_id=a.project_id AND s.name=substr(a.target,instr(a.target,'/')+1)
  WHERE a.action IN ('secrets.pull','secrets.view') AND (s.id IS NOT NULL OR a.target LIKE '%/shared')
  GROUP BY 1,2,3;
UPDATE members SET last_active=COALESCE((SELECT MAX(a.at) FROM audit a WHERE a.org_id=members.org_id AND a.actor_id=members.user_id),0);
`, `
-- apps like Claude that people connect to their account (OAuth), and what each connection may do
CREATE TABLE app_clients(
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  redirects TEXT NOT NULL,                                          -- JSON list
  created_at INTEGER NOT NULL
);
CREATE TABLE app_grants(
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  client_id TEXT NOT NULL,
  name TEXT NOT NULL,
  host TEXT NOT NULL,                                               -- where the app lives; empty for a program on the person's computer
  scopes TEXT NOT NULL,                                             -- read | write | values, separated by spaces
  method TEXT NOT NULL DEFAULT '',                                  -- how the person was signed in when they allowed it
  mfa INTEGER NOT NULL DEFAULT 0,
  refresh_exp INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  last_used INTEGER NOT NULL DEFAULT 0,
  last_ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_app_grants_user ON app_grants(user_id);
-- every pair of tokens a connection got. Replaced ones stay, to notice when one is used again
CREATE TABLE app_tokens(
  refresh_hash TEXT PRIMARY KEY,
  access_hash TEXT NOT NULL UNIQUE,
  grant_id TEXT NOT NULL REFERENCES app_grants(id) ON DELETE CASCADE,
  access_exp INTEGER NOT NULL,
  refresh_exp INTEGER NOT NULL,
  replaced_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_app_tokens_grant ON app_tokens(grant_id);

-- accounts at hosting providers, and which variables are copied to which place there
CREATE TABLE hosting(
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,                                           -- vercel, netlify, ...
  label TEXT NOT NULL,                                              -- what it is called there
  config TEXT NOT NULL DEFAULT '{}',                                -- JSON: project id, region, ... nothing secret
  token_enc BLOB NOT NULL,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  token_at INTEGER NOT NULL
);
CREATE INDEX idx_hosting_project ON hosting(project_id);
CREATE TABLE hosting_targets(
  id TEXT PRIMARY KEY,
  hosting_id TEXT NOT NULL REFERENCES hosting(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  env_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  service_id TEXT NOT NULL DEFAULT '',
  place TEXT NOT NULL DEFAULT '',                                   -- production, preview, ... if the provider has such a thing
  prefix TEXT NOT NULL DEFAULT '',
  auto INTEGER NOT NULL DEFAULT 1,
  deploy INTEGER NOT NULL DEFAULT 0,                                -- 1 = ask the provider to deploy again after a change
  hook_enc BLOB NOT NULL DEFAULT x'',                               -- an address that starts a deployment
  hook_host TEXT NOT NULL DEFAULT '',
  deploy_due INTEGER NOT NULL DEFAULT 0,                            -- 1 = values were sent, the deployment still has to be started
  deployed_at INTEGER NOT NULL DEFAULT 0,
  synced_keys TEXT NOT NULL DEFAULT '[]',
  sent TEXT NOT NULL DEFAULT '{}',
  skipped TEXT NOT NULL DEFAULT '{}',
  dirty INTEGER NOT NULL DEFAULT 0,                                 -- as in sync_targets
  removing INTEGER NOT NULL DEFAULT 0,
  retry_at INTEGER NOT NULL DEFAULT 0,
  fails INTEGER NOT NULL DEFAULT 0,
  last_status TEXT NOT NULL DEFAULT '',
  last_sync_at INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_hosting_targets ON hosting_targets(project_id, env_id);
`, `
-- a provider was broken into, or a key leaked: what has to be replaced, and how far that got
CREATE TABLE incidents(
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  provider TEXT NOT NULL DEFAULT '',                                -- vercel, github ... or '' for a search by name
  words TEXT NOT NULL DEFAULT '',                                   -- what was searched for
  note TEXT NOT NULL DEFAULT '',
  opened_by TEXT NOT NULL,
  opened_at INTEGER NOT NULL,
  closed_by TEXT NOT NULL DEFAULT '',
  closed_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_incidents_org ON incidents(org_id, opened_at DESC);
CREATE TABLE incident_items(
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL,                                         -- no references: the list stays complete when these are deleted
  env_id TEXT NOT NULL,
  service_id TEXT NOT NULL DEFAULT '',
  project TEXT NOT NULL,
  env TEXT NOT NULL,
  service TEXT NOT NULL,
  key TEXT NOT NULL,
  version INTEGER NOT NULL,                                         -- the one that got out
  print TEXT NOT NULL,                                              -- keyed fingerprint of its value; '' when it was gone, 'old' when replaced already
  skipped_by TEXT NOT NULL DEFAULT ''                               -- somebody decided that it doesn't matter
);
CREATE INDEX idx_incident_items ON incident_items(incident_id);

-- what a provider has from envx, by the name it has there. It outlives the connection, the project and the variable:
-- only when envx has deleted it there it goes away.
CREATE TABLE sent_vars(
  target_id TEXT NOT NULL,
  salt_id TEXT NOT NULL,                                            -- what print was made with
  name TEXT NOT NULL,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,                                           -- vercel ... or github
  project_id TEXT NOT NULL,
  env_id TEXT NOT NULL,
  service_id TEXT NOT NULL,
  project TEXT NOT NULL,
  env TEXT NOT NULL,
  service TEXT NOT NULL,
  prefix TEXT NOT NULL,
  print TEXT NOT NULL,                                              -- keyed fingerprint of the value, '' when not known
  PRIMARY KEY(target_id, name)
) WITHOUT ROWID;
CREATE INDEX idx_sent_vars ON sent_vars(org_id, provider);
INSERT INTO sent_vars(target_id,salt_id,name,org_id,provider,project_id,env_id,service_id,project,env,service,prefix,print)
  SELECT T.id,T.id,j.value,p.org_id,COALESCE((SELECT provider FROM hosting WHERE id=T.hosting_id),''),T.project_id,T.env_id,T.service_id,p.slug,e.slug,COALESCE((SELECT name FROM services WHERE id=T.service_id),'shared'),T.prefix,COALESCE(json_extract(T.sent,'$."'||j.value||'"'),'')
  FROM hosting_targets T JOIN projects p ON p.id=T.project_id JOIN environments e ON e.id=T.env_id, json_each(T.synced_keys) j;
CREATE TRIGGER hosting_targets_sent_insert AFTER INSERT ON hosting_targets BEGIN
  DELETE FROM sent_vars WHERE target_id=NEW.id AND name NOT IN (SELECT value FROM json_each(NEW.synced_keys));
  INSERT INTO sent_vars(target_id,salt_id,name,org_id,provider,project_id,env_id,service_id,project,env,service,prefix,print)
    SELECT NEW.id,NEW.id,j.value,p.org_id,COALESCE((SELECT provider FROM hosting WHERE id=NEW.hosting_id),''),NEW.project_id,NEW.env_id,NEW.service_id,p.slug,e.slug,COALESCE((SELECT name FROM services WHERE id=NEW.service_id),'shared'),NEW.prefix,COALESCE(json_extract(NEW.sent,'$."'||j.value||'"'),'')
    FROM json_each(NEW.synced_keys) j JOIN projects p ON p.id=NEW.project_id JOIN environments e ON e.id=NEW.env_id WHERE true
    ON CONFLICT(target_id,name) DO UPDATE SET print=excluded.print,prefix=excluded.prefix,env_id=excluded.env_id,service_id=excluded.service_id,project=excluded.project,env=excluded.env,service=excluded.service;
END;
CREATE TRIGGER hosting_targets_sent_update AFTER UPDATE OF synced_keys,sent ON hosting_targets BEGIN
  DELETE FROM sent_vars WHERE target_id=NEW.id AND name NOT IN (SELECT value FROM json_each(NEW.synced_keys));
  INSERT INTO sent_vars(target_id,salt_id,name,org_id,provider,project_id,env_id,service_id,project,env,service,prefix,print)
    SELECT NEW.id,NEW.id,j.value,p.org_id,COALESCE((SELECT provider FROM hosting WHERE id=NEW.hosting_id),''),NEW.project_id,NEW.env_id,NEW.service_id,p.slug,e.slug,COALESCE((SELECT name FROM services WHERE id=NEW.service_id),'shared'),NEW.prefix,COALESCE(json_extract(NEW.sent,'$."'||j.value||'"'),'')
    FROM json_each(NEW.synced_keys) j JOIN projects p ON p.id=NEW.project_id JOIN environments e ON e.id=NEW.env_id WHERE true
    ON CONFLICT(target_id,name) DO UPDATE SET print=excluded.print,prefix=excluded.prefix,env_id=excluded.env_id,service_id=excluded.service_id,project=excluded.project,env=excluded.env,service=excluded.service;
END;
INSERT INTO sent_vars(target_id,salt_id,name,org_id,provider,project_id,env_id,service_id,project,env,service,prefix,print)
  SELECT T.id,T.id,j.value,p.org_id,'github',T.project_id,T.env_id,T.service_id,p.slug,e.slug,COALESCE((SELECT name FROM services WHERE id=T.service_id),'shared'),T.prefix,COALESCE(json_extract(T.sent,'$."'||j.value||'"'),'')
  FROM sync_targets T JOIN projects p ON p.id=T.project_id JOIN environments e ON e.id=T.env_id, json_each(T.synced_keys) j;
CREATE TRIGGER sync_targets_sent_insert AFTER INSERT ON sync_targets BEGIN
  DELETE FROM sent_vars WHERE target_id=NEW.id AND name NOT IN (SELECT value FROM json_each(NEW.synced_keys));
  INSERT INTO sent_vars(target_id,salt_id,name,org_id,provider,project_id,env_id,service_id,project,env,service,prefix,print)
    SELECT NEW.id,NEW.id,j.value,p.org_id,'github',NEW.project_id,NEW.env_id,NEW.service_id,p.slug,e.slug,COALESCE((SELECT name FROM services WHERE id=NEW.service_id),'shared'),NEW.prefix,COALESCE(json_extract(NEW.sent,'$."'||j.value||'"'),'')
    FROM json_each(NEW.synced_keys) j JOIN projects p ON p.id=NEW.project_id JOIN environments e ON e.id=NEW.env_id WHERE true
    ON CONFLICT(target_id,name) DO UPDATE SET print=excluded.print,prefix=excluded.prefix,env_id=excluded.env_id,service_id=excluded.service_id,project=excluded.project,env=excluded.env,service=excluded.service;
END;
CREATE TRIGGER sync_targets_sent_update AFTER UPDATE OF synced_keys,sent ON sync_targets BEGIN
  DELETE FROM sent_vars WHERE target_id=NEW.id AND name NOT IN (SELECT value FROM json_each(NEW.synced_keys));
  INSERT INTO sent_vars(target_id,salt_id,name,org_id,provider,project_id,env_id,service_id,project,env,service,prefix,print)
    SELECT NEW.id,NEW.id,j.value,p.org_id,'github',NEW.project_id,NEW.env_id,NEW.service_id,p.slug,e.slug,COALESCE((SELECT name FROM services WHERE id=NEW.service_id),'shared'),NEW.prefix,COALESCE(json_extract(NEW.sent,'$."'||j.value||'"'),'')
    FROM json_each(NEW.synced_keys) j JOIN projects p ON p.id=NEW.project_id JOIN environments e ON e.id=NEW.env_id WHERE true
    ON CONFLICT(target_id,name) DO UPDATE SET print=excluded.print,prefix=excluded.prefix,env_id=excluded.env_id,service_id=excluded.service_id,project=excluded.project,env=excluded.env,service=excluded.service;
END;

-- what the code expects: a rule for one name in every environment. No values.
CREATE TABLE var_specs(
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  service_id TEXT NOT NULL DEFAULT '',
  key TEXT NOT NULL,
  about TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT '',                                    -- '' | url | number | bool | json
  example TEXT NOT NULL DEFAULT '',
  required TEXT NOT NULL DEFAULT '[]',                              -- JSON list of environment ids, or ["*"]
  updated_by TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(project_id, service_id, key)
) WITHOUT ROWID;
`}

// Open opens (creating if needed) the database under dataDir.
func Open(dataDir string) (*sql.DB, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	dsn := fileURI(filepath.Join(dataDir, File)) +
		"?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_txlock=immediate"
	d, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	d.SetMaxOpenConns(8)
	if err := migrate(d, dataDir); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// migrate brings the schema up to date. It uses one connection with foreign keys off, because rebuilding a table
// would otherwise delete everything that refers to it, and it copies an existing database first.
func migrate(d *sql.DB, dataDir string) error {
	ctx := context.Background()
	c, err := d.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	var v int
	if err := c.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v > len(migrations) {
		return fmt.Errorf("this database was last used by a newer version of envx (schema %d, this version knows %d); update envx instead of going back", v, len(migrations))
	}
	if v == len(migrations) {
		return nil
	}
	if v > 0 {
		dst := filepath.Join(dataDir, fmt.Sprintf("envx-before-schema-%d.db", len(migrations)))
		if _, err := os.Stat(dst); os.IsNotExist(err) {
			if _, err := c.ExecContext(ctx, "VACUUM INTO ?", dst); err != nil {
				return fmt.Errorf("could not copy the database before upgrading it: %w", err)
			}
			os.Chmod(dst, 0o600)
		}
	}
	if _, err := c.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		return err
	}
	defer c.ExecContext(ctx, "PRAGMA foreign_keys=ON")
	for i := v; i < len(migrations); i++ {
		if err := migrateStep(ctx, c, i); err != nil {
			return fmt.Errorf("schema %d: %w", i+1, err)
		}
	}
	return nil
}

func migrateStep(ctx context.Context, c *sql.Conn, i int) error {
	tx, err := c.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(migrations[i]); err != nil {
		return err
	}
	rows, err := tx.Query("PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	broken := rows.Next()
	rows.Close()
	if broken {
		return errors.New("the upgrade would leave rows that point nowhere; nothing was changed")
	}
	if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", i+1)); err != nil {
		return err
	}
	return tx.Commit()
}
