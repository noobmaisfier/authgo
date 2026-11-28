-- authgo : tokens des fournisseurs OAuth (optionnels, chiffrés AES-256-GCM) et données associées aux jetons.
alter table auth_accounts add column if not exists access_token_enc text;
alter table auth_accounts add column if not exists refresh_token_enc text;
alter table auth_accounts add column if not exists access_token_expires_at timestamptz;
alter table auth_accounts add column if not exists scope text;

-- Données d'un jeton à usage unique (ex. billet de fin de connexion Apple).
alter table auth_verifications add column if not exists data text;
