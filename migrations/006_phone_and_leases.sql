-- authgo : numéros de téléphone vérifiés (2FA par SMS), journal des SMS envoyés, verrou de rafraîchissement OAuth.

-- Seuls les numéros VÉRIFIÉS sont stockés (format E.164, ex. +221771234567), uniques entre utilisateurs.
alter table auth_users add column if not exists phone_number text;
create unique index if not exists auth_users_phone_number_idx on auth_users(phone_number) where phone_number is not null;

-- Journal des envois : sert à plafonner les SMS (coût, abus type « SMS pumping »).
create table if not exists auth_sms_log (
    id         bigserial primary key,
    user_id    bigint not null references auth_users(id) on delete cascade,
    phone      text not null,
    purpose    text not null,
    created_at timestamptz not null default now()
);
create index if not exists auth_sms_log_user_idx on auth_sms_log(user_id, created_at);
create index if not exists auth_sms_log_phone_idx on auth_sms_log(phone, created_at);

-- Bail (lease) pris par l'instance qui rafraîchit un token OAuth : une seule à la fois, même avec plusieurs serveurs.
alter table auth_accounts add column if not exists refresh_lock_until timestamptz;
