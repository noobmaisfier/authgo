-- authgo : email optionnel (comptes créés par téléphone), codes de connexion par téléphone, liens magiques,
-- journal des SMS sans utilisateur (envois de connexion vers un numéro encore inconnu).

-- Un compte peut ne pas avoir d'email (connexion par téléphone). L'unicité reste garantie pour les emails présents.
alter table auth_users alter column email drop not null;

-- Code de connexion par téléphone : indexé par numéro, car le compte peut ne pas exister encore.
create table if not exists auth_phone_codes (
    phone      text primary key,
    code_hash  text not null,
    attempts   integer not null default 0,
    expires_at timestamptz not null,
    created_at timestamptz not null default now()
);

-- Lien magique : indexé par email, car le compte peut ne pas exister encore. Seul le hash du jeton est stocké.
create table if not exists auth_magic_links (
    token_hash text primary key,
    email      text not null,
    name       text,
    expires_at timestamptz not null,
    created_at timestamptz not null default now()
);
create index if not exists auth_magic_links_email_idx on auth_magic_links(email, created_at);

-- Journal des SMS : utilisateur optionnel + adresse IP (plafond des envois non authentifiés).
alter table auth_sms_log alter column user_id drop not null;
alter table auth_sms_log add column if not exists ip text;
create index if not exists auth_sms_log_ip_idx on auth_sms_log(ip, created_at);
