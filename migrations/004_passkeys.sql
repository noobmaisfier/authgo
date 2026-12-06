-- authgo : passkeys (WebAuthn) et défis en cours.
-- credential contient le credential WebAuthn sérialisé (clé publique, compteur, drapeaux) :
-- aucune donnée secrète, la clé privée ne quitte jamais l'appareil de l'utilisateur.
create table if not exists auth_passkeys (
    id            bigint generated always as identity primary key,
    user_id       bigint not null references auth_users(id) on delete cascade,
    name          text not null,
    credential_id bytea not null unique,
    credential    jsonb not null,
    created_at    timestamptz not null default now(),
    last_used_at  timestamptz
);
create index if not exists auth_passkeys_user_id_idx on auth_passkeys(user_id);

-- Défi (challenge) d'une cérémonie en cours : usage unique, 5 minutes. Seul le hash de l'identifiant est stocké.
create table if not exists auth_webauthn_challenges (
    id_hash    text primary key,
    kind       text not null,
    user_id    bigint references auth_users(id) on delete cascade,
    session    jsonb not null,
    name       text,
    expires_at timestamptz not null
);
create index if not exists auth_webauthn_challenges_expires_at_idx on auth_webauthn_challenges(expires_at);
