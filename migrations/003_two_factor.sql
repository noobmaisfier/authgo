-- authgo : 2FA TOTP + compteur de tentatives des challenges.
alter table auth_users add column if not exists two_factor_enabled boolean not null default false;
alter table auth_verifications add column if not exists attempts integer not null default 0;

-- Le secret TOTP est chiffré (AES-256-GCM) avec Config.TwoFactor.EncryptionKey.
-- Les codes de secours sont stockés hashés (SHA-256) et consommés un par un.
-- last_step empêche de rejouer un code TOTP déjà utilisé.
create table if not exists auth_two_factor (
    user_id           bigint primary key references auth_users(id) on delete cascade,
    secret_enc        text not null,
    backup_codes_hash text[] not null default '{}',
    last_step         bigint not null default 0,
    created_at        timestamptz not null default now()
);
