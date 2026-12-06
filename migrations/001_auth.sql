-- authgo : schéma de base (idempotent), généré avec `qlx gen` (ids: string / bigint).

create table if not exists auth_users (
    id             bigint generated always as identity primary key,
    name           text not null,
    email          text not null unique check (email = lower(email)),
    email_verified boolean not null default false,
    image          text,
    created_at     timestamptz not null default now(),
    updated_at     timestamptz not null default now()
);

-- Un compte = une façon de se connecter (provider_id = 'credential' pour email+mot de passe).
-- Prêt pour OAuth : provider_id = 'google', account_id = id côté provider, password_hash null.
create table if not exists auth_accounts (
    id            bigint generated always as identity primary key,
    user_id       bigint not null references auth_users(id) on delete cascade,
    provider_id   text not null,
    account_id    text not null,
    password_hash text,
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now(),
    unique (provider_id, account_id)
);
create index if not exists auth_accounts_user_id_idx on auth_accounts(user_id);

-- Seul le hash SHA-256 du token est stocké : une fuite de la base ne donne pas de sessions valides.
create table if not exists auth_sessions (
    id         bigint generated always as identity primary key,
    user_id    bigint not null references auth_users(id) on delete cascade,
    token_hash text not null unique,
    expires_at timestamptz not null,
    ip_address text,
    user_agent text,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);
create index if not exists auth_sessions_user_id_idx on auth_sessions(user_id);
create index if not exists auth_sessions_expires_at_idx on auth_sessions(expires_at);

-- Tokens à usage unique (reset_password, verify_email), stockés hashés.
create table if not exists auth_verifications (
    id         bigint generated always as identity primary key,
    user_id    bigint not null references auth_users(id) on delete cascade,
    kind       text not null,
    token_hash text not null unique,
    expires_at timestamptz not null,
    created_at timestamptz not null default now()
);
create index if not exists auth_verifications_user_kind_idx on auth_verifications(user_id, kind);
