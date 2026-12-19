-- 0026_social_oauth_states.sql
-- Persist only hashes of Meta OAuth state values so each callback can be consumed once.
-- The signed state remains the browser credential; this table is the replay-prevention ledger.

create table if not exists crm.social_oauth_states (
  state_hash text primary key check (state_hash ~ '^[a-f0-9]{64}$'),
  workspace_id text not null references crm.workspaces(id) on delete cascade,
  account_id text not null,
  dropped_scopes text[] not null default '{}',
  expires_at timestamptz not null,
  consumed_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists social_oauth_states_expiry_idx
  on crm.social_oauth_states (expires_at)
  where consumed_at is null;

create index if not exists social_oauth_states_workspace_idx
  on crm.social_oauth_states (workspace_id, created_at desc);
