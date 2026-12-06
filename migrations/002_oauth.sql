-- authgo : état des flux OAuth en cours (usage unique, 10 min).
-- On ne stocke que le hash du `state` ; le code_verifier PKCE reste côté serveur.
create table if not exists auth_oauth_states (
    state_hash            text primary key,
    provider              text not null,
    code_verifier         text not null,
    callback_url          text,
    error_callback_url    text,
    new_user_callback_url text,
    link_user_id          bigint references auth_users(id) on delete cascade,
    expires_at            timestamptz not null,
    created_at            timestamptz not null default now()
);
create index if not exists auth_oauth_states_expires_at_idx on auth_oauth_states(expires_at);
