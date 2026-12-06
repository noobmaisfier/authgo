# authgo

Authentification pour backends Go (`net/http` + PostgreSQL/pgx) avec un client TypeScript, dans l'esprit de better-auth.

| Fonction | |
|---|---|
| Email + mot de passe | inscription, connexion, changement, reset, vérification d'email |
| Sessions | cookie HttpOnly (web) ou jeton bearer (mobile), multi-sessions, révocation |
| OAuth | Google, GitHub, Apple ou ton fournisseur (Authorization Code + PKCE), liaison de comptes, tokens du fournisseur stockés chiffrés et rafraîchis |
| Mobile | connexion native par ID token (Google, Apple) |
| 2FA | TOTP + codes de secours + code par email, SMS ou WhatsApp + « faire confiance à cet appareil » |
| Passkeys | WebAuthn (Face ID, Touch ID, Windows Hello, clés de sécurité), sans mot de passe |
| Sans mot de passe | lien magique par email, code par SMS ou WhatsApp (compte sans email possible) |
| Cycle de vie du compte | changement d'email, suppression (avec confirmation optionnelle), export des données |
| Exploitation | rotation des clés de chiffrement sans interruption |

## Installation

Nécessite Go 1.27+ (dépendances : pgx, qlx, golang.org/x/crypto, go-webauthn, golang-jwt).

```bash
go get github.com/noobmaisfier/authgo   # adapte le chemin de module dans go.mod
go mod tidy
```

## Go : démarrage rapide

```go
auth, err := authgo.New(authgo.Config{
    DB:             pool,                                  // *pgxpool.Pool
    IDKey:          idKey,                                 // >= 16 octets pour les IDs opaques (ou qt.SetIDKey)
    BaseURL:        "https://api.monsaas.com",
    TrustedOrigins: []string{"https://app.monsaas.com"},   // front : CORS + CSRF + redirections
    EmailAndPassword: authgo.EmailAndPasswordConfig{
        SendResetPassword: func(ctx context.Context, m authgo.EmailPayload) error { /* Resend, SES... */ return nil },
    },
})
authgo.Migrate(ctx, pool)       // idempotent ; ou copie migrations/*.sql dans tes propres migrations
auth.Mount(mux)                 // /api/auth/*

mux.Handle("GET /api/me", auth.RequireAuth(handler))   // authgo.FromContext(r.Context()).User
```

Exemple complet et exécutable : `example/main.go`.

## TypeScript

```ts
import { createAuthClient } from "authgo-client";
export const authClient = createAuthClient({ baseURL: "https://api.monsaas.com" });

const { data, error } = await authClient.signIn.email({ email, password });
if (error) console.log(error.code); // "INVALID_EMAIL_OR_PASSWORD", "EMAIL_NOT_VERIFIED", ...

// React
import { useSession } from "authgo-client/react";
const { data: session, isPending } = useSession(authClient);
```

Mobile : `createAuthClient({ baseURL, mode: "bearer", tokenStorage })`.
Succès : le JSON directement. Erreur : `{ "code": "...", "message": "..." }` avec le bon statut HTTP.
**i18n** : tous les codes d'erreur (`error.code`, typés dans `AuthErrorCode`) sont stables et prévus pour la traduction côté front (ex. `t(\`auth.errors.${error.code}\`)`) ; les callbacks email/SMS vous laissent également choisir la langue d'envoi.

## OAuth web (Google, GitHub, ton fournisseur)

```go
OAuth: authgo.OAuthConfig{Providers: []authgo.OAuthProvider{
    authgo.Google(os.Getenv("GOOGLE_CLIENT_ID"), os.Getenv("GOOGLE_CLIENT_SECRET")),
    authgo.GitHub(os.Getenv("GITHUB_CLIENT_ID"), os.Getenv("GITHUB_CLIENT_SECRET")),
}},
```

URL de callback à déclarer chez chaque fournisseur : `{BaseURL}/api/auth/oauth/callback/{id}`
(ex. `https://api.monsaas.com/api/auth/oauth/callback/google`).

```ts
await authClient.signIn.oauth({ provider: "google", callbackURL: "https://app.monsaas.com/dashboard",
                                errorCallbackURL: "https://app.monsaas.com/login" }); // ?error=CODE en cas d'échec
```

Autre fournisseur : remplis `OAuthProvider{ID, ClientID, ClientSecret, Scopes, AuthURL, TokenURL, FetchProfile}`.
Le flux web exige le mode cookie.

### Apple (web)

```go
authgo.AppleWeb("com.monsaas.web", teamID, keyID, os.Getenv("APPLE_PRIVATE_KEY_P8")) // .WithAudiences(bundleID) pour accepter aussi iOS natif
```

URL de retour à déclarer chez Apple : `{BaseURL}/api/auth/oauth/callback/apple`. authgo génère tout seul le secret client
(JWT ES256, 5 min) et gère le retour `form_post` d'Apple : un POST cross-site, d'où un `BaseURL` en https obligatoire
(ou localhost), un cookie de liaison en `SameSite=None`, et une session ouverte par une 2ᵉ requête GET reliée à la 1ʳᵉ par
un billet à usage unique. Le nom de l'utilisateur n'est envoyé par Apple qu'à la toute première autorisation : authgo le lit
dans ce POST. Côté TypeScript : `authClient.signIn.oauth({ provider: "apple" })`, comme les autres.

### Utiliser les APIs du fournisseur (tokens stockés)

```go
OAuth: authgo.OAuthConfig{
    Providers:          providers,
    StoreTokens:        true,
    TokenEncryptionKey: key,           // 32 octets, hors base, ne pas changer
},
```

```go
tok, err := auth.OAuthAccessToken(ctx, userID, "google")   // rafraîchi automatiquement s'il a expiré
req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
```

`OAuthAccessToken` est sûr en concurrence, **y compris entre plusieurs instances** de ton serveur : un bail en base garantit
qu'un seul appelant rafraîchit, les autres reçoivent le token tout frais. C'est indispensable avec les fournisseurs qui font
tourner les refresh tokens (chacun ne sert qu'une fois). Le rafraîchissement va toujours au bout et enregistre le nouveau
refresh token, même si le contexte de l'appelant est annulé ; le bail d'une instance qui plante expire seul (30 s).

**Révocation** : quand un compte est délié (`unlinkAccount`, réponse `{ status, revoked }`), authgo révoque aussi l'accès chez le
fournisseur (Google, Apple : RFC 7009 ; GitHub : suppression de l'autorisation). Au mieux : si le fournisseur ne répond pas, le
déliement a quand même lieu (`revoked: false`). Pour couper l'accès à tes APIs sans délier la connexion :
`auth.RevokeOAuthAccess(ctx, userID, "google")`. Autre fournisseur : renseigne `RevokeURL` (RFC 7009) ou `RevokeFunc`.
Sans `StoreTokens`, il n'y a aucun token à révoquer.

Les tokens sont chiffrés (AES-256-GCM) et ne sont jamais exposés par l'API HTTP. Google ne renvoie un refresh token qu'au
premier consentement : ajoute `"prompt": "consent"` dans `AuthParams` si tu en veux un à chaque connexion. Erreur
`OAUTH_TOKEN_UNAVAILABLE` : l'utilisateur doit se reconnecter (accès révoqué ou expiré sans refresh token).

Règles de liaison de comptes :
- compte fournisseur déjà lié → connexion ;
- email déjà connu → liaison **seulement si le fournisseur garantit l'email** (sinon `ACCOUNT_NOT_LINKED`) ;
- sinon → création du compte (`OnUserCreated` est appelé).

## Mobile : ID token (Google, Apple)

L'app obtient un ID token avec le SDK natif, puis l'envoie à l'API (mode `bearer`, aucune redirection).

```go
authgo.Google(id, secret).WithAudiences(iosClientID, androidClientID), // aud = client ID de la plateforme
authgo.Apple("com.monsaas.app"),                                       // bundle ID
```

```ts
await authClient.signIn.idToken({ provider: "apple", idToken, nonce, name });
await authClient.linkIdToken({ provider: "google", idToken });          // lier à un compte connecté
```

Le serveur vérifie la signature RS256 (clés JWKS en cache), l'émetteur, l'audience, l'expiration et le nonce
si tu le passes (fais-le : il lie le token à la tentative). Mêmes règles de liaison que ci-dessus.

Un ID token Apple natif (bundle ID de l'app iOS) est accepté si tu l'ajoutes avec `.WithAudiences(bundleID)` ; la
vérification utilise `golang-jwt` (RS256 uniquement, expiration obligatoire, marge de 60 s).

## Double authentification (TOTP)

```go
TwoFactor: authgo.TwoFactorConfig{
    Enabled:       true,
    Issuer:        "MonSaaS",     // nom affiché dans l'appli d'authentification
    EncryptionKey: key,           // 32 octets (openssl rand -base64 32), hors base, ne pas changer
},
```

```ts
const { data } = await authClient.twoFactor.enable({ password });   // data.totpURI -> QR code, data.backupCodes
await authClient.twoFactor.confirm({ code });                       // premier code => 2FA active

const res = await authClient.signIn.email({ email, password });
if (res.data && "twoFactorRequired" in res.data) {
  await authClient.twoFactor.verify({ code, trustDevice: true });   // ou { code, backup: true }
}
// désactivation : mot de passe exigé (ou code TOTP pour un compte sans mot de passe)
await authClient.twoFactor.disable({ password });                   // ou { code }
```

**Code par email** (optionnel) : renseigne `TwoFactor.SendOTP` (ton envoi d'email ; `OTPExpiresIn`, 5 min par défaut) puis
`await authClient.twoFactor.sendOtp()` et `verify({ code, otp: true })`. Un nouvel envoi invalide le précédent et les 5 essais du
challenge restent partagés. Ce fallback rend la 2FA aussi solide que la boîte mail : à toi de décider de l'activer.

**Code par SMS** (optionnel) : renseigne `SMS.Send` (ton fournisseur : Twilio, Vonage, une passerelle locale...). L'utilisateur
enregistre d'abord un numéro, **vérifié** par un code SMS (il n'est stocké qu'une fois vérifié, et unique entre comptes) :

```go
SMS: authgo.SMSConfig{
    Send: func(ctx context.Context, m authgo.SMSMessage) error { // m.Phone (E.164), m.Code, m.Purpose ("verify_phone"|"two_factor")
        return sendViaMyGateway(ctx, m.Phone, fmt.Sprintf("Votre code MonSaaS : %s", m.Code))
    },
    // MaxPerUserPerHour (défaut 5) et MaxPerPhonePerDay (défaut 10) plafonnent les envois
},
```

```ts
await authClient.phone.sendCode({ phone: "+221 77 123 45 67", password });   // mot de passe exigé s'il y en a un
await authClient.phone.verify({ code });                                      // user.phoneNumber = "+221771234567"
// à la connexion, si l'application est perdue :
await authClient.twoFactor.sendOtp({ channel: "sms" });                       // => { sentTo: "+221*******67" }
await authClient.twoFactor.verify({ code, otp: true });
```

Un SMS coûte de l'argent et attire les abus (« SMS pumping », harcèlement d'un numéro) : les plafonds par utilisateur/heure et par
numéro/jour sont appliqués en base à chaque envoi (vérification de numéro comme 2FA), et un code SMS compte dans les 5 essais du
challenge. Le texte du message et sa langue restent à toi.

`trustDevice: true` dispense du code sur cet appareil pendant 30 jours (`TrustDeviceExpiresIn`,
ou `DisableTrustedDevices`). Les appareils de confiance sont révoqués à la désactivation de la 2FA et au reset
du mot de passe. Après un OAuth web, le front est redirigé vers `callbackURL?twoFactorRequired=1` : affiche le
champ de code puis appelle `twoFactor.verify`.

## Passkeys (WebAuthn)

```go
Passkey: authgo.PasskeyConfig{Enabled: true, RPName: "MonSaaS"},
// RPID : domaine du site (défaut : hôte de la 1re TrustedOrigins). Ne change plus après la mise en production.
```

```ts
await authClient.passkey.register({ name: "MacBook", password });   // ajoute une passkey (mot de passe exigé s'il y en a un)
await authClient.signIn.passkey();                                   // connexion sans email ni mot de passe
await authClient.passkey.list();  await authClient.passkey.rename({ id, name });  await authClient.passkey.delete({ id });
```

Passkey = identifiant découvrable + vérification de l'utilisateur obligatoires, donc déjà multi-facteur : pas de
code TOTP ensuite. La dernière méthode de connexion d'un compte ne peut pas être supprimée.

## Connexion sans mot de passe

### Lien magique (email)

```go
MagicLink: authgo.MagicLinkConfig{
    Send: func(ctx context.Context, m authgo.MagicLinkPayload) error { /* m.Email, m.URL, m.NewUser */ return nil },
    AutoSignUp: true, // crée le compte au clic si l'adresse est inconnue (sinon, une adresse inconnue ne reçoit rien)
},
```

```ts
await authClient.signIn.magicLink({ email, callbackURL: "https://app.monsaas.com/magic-link" });
// ta page /magic-link lit ?token=... puis :
const { data } = await authClient.magicLink.verify({ token });   // session (ou challenge 2FA), data.isNewUser
```

Le lien pointe vers **ta page front**, qui appelle ensuite l'API : un GET direct vers l'API serait consommé par les scanners
d'emails avant l'utilisateur. Réponse identique que l'adresse soit connue ou non (pas d'énumération), délai minimal de 30 s
entre deux envois à la même adresse, un seul lien valide par adresse, usage unique, 15 min. Si le compte existait avec un
email jamais vérifié (squat possible), son mot de passe, ses sessions et ses tokens sont retirés avant la connexion ; la
réinitialisation de mot de passe permet d'en redéfinir un (elle crée le compte « mot de passe » s'il n'existe pas).

### Téléphone (SMS ou WhatsApp)

```go
SMS: authgo.SMSConfig{
    Channels: []string{"sms", "whatsapp"},     // défaut : ["sms"]
    Send: func(ctx context.Context, m authgo.SMSMessage) error { /* m.Phone, m.Code, m.Channel, m.Purpose, m.NewUser */ return nil },
},
PhoneLogin: authgo.PhoneLoginConfig{Enabled: true, AutoSignUp: true},
```

```ts
await authClient.signIn.phone.sendCode({ phone: "+221 77 123 45 67", channel: "whatsapp" });
const { data } = await authClient.signIn.phone.verify({ phone: "+221 77 123 45 67", code, name: "Fatou" });
```

Un compte créé par téléphone n'a **pas d'email** (`user.email === null`) : il peut en ajouter un avec `changeEmail`. Le numéro est
alors une méthode de connexion : on ne peut pas retirer la dernière (`LAST_LOGIN_METHOD`). Le code dure 5 min, 5 essais, et ne
sert qu'une fois même si deux vérifications arrivent en même temps. Plafonds appliqués en base : par numéro et par jour
(`SMS.MaxPerPhonePerDay`, 10), par IP et par heure (`PhoneLogin.MaxPerIPPerHour`, 20 : l'envoi ne demande aucune authentification,
c'est la cible classique du « SMS pumping »), et par utilisateur et par heure (`SMS.MaxPerUserPerHour`, 5). Ton `Send` choisit
l'API selon `m.Channel` (Twilio, par exemple, gère SMS et WhatsApp). Attention : les opérateurs recyclent les numéros ; un numéro
réattribué peut ouvrir l'ancien compte. La 2FA TOTP s'applique aussi à ces connexions.

## Cycle de vie du compte

```ts
// Changer d'email (ou en ajouter un à un compte créé par téléphone) : le lien part vers la NOUVELLE adresse
await authClient.changeEmail({ newEmail, password, callbackURL: "https://app.monsaas.com/confirm-email" });
await authClient.confirmEmailChange({ token });          // appelé par ta page, après un clic

// Supprimer le compte
const { data } = await authClient.deleteAccount({ password });  // data.deleted, ou data.confirmationSent
await authClient.confirmDeleteAccount({ token });               // si un email de confirmation est configuré

// Exporter ses données (JSON)
const { data: archive } = await authClient.exportData({ password });
```

```go
EmailAndPassword: authgo.EmailAndPasswordConfig{
    SendChangeEmailVerification: func(ctx context.Context, m authgo.ChangeEmailPayload) error { /* m.NewEmail, m.URL */ return nil },
    SendEmailChangedNotice:      func(ctx context.Context, m authgo.EmailChangedPayload) error { /* prévient l'ANCIENNE adresse */ return nil },
},
Account: authgo.AccountConfig{
    SendDeleteConfirmation: func(ctx context.Context, m authgo.DeleteAccountPayload) error { return nil }, // optionnel
},
Hooks: authgo.Hooks{
    BeforeUserDelete: func(ctx context.Context, u authgo.User) error { /* refuser : commandes en cours... */ return nil },
    OnUserDeleted:    func(ctx context.Context, u authgo.User) error { /* supprimer/anonymiser les données de TON produit */ return nil },
    ExportData:       func(ctx context.Context, userID authgo.UserID) (map[string]any, error) { /* ajoutées sous "app" */ return nil, nil },
},
```

- **Changement d'email** : mot de passe exigé s'il y en a un ; l'email du compte ne change qu'au clic sur le lien reçu à la nouvelle adresse (une
  nouvelle demande remplace la précédente) ; les liens de reset et de vérification en attente, partis vers l'ancienne adresse, sont invalidés ;
  l'ancienne adresse peut être prévenue. Les liens passent par ta page front (POST de confirmation) : un scanner d'emails ne peut ni changer
  un email ni supprimer un compte en « cliquant ».
- **Suppression** : mot de passe exigé s'il y en a un ; sans mot de passe (compte OAuth, téléphone...), la session doit dater de moins de 10 min
  (`FreshSessionAge`, sinon `SESSION_NOT_FRESH`) ; avec `SendDeleteConfirmation`, un lien (1 h) est envoyé et le hook est consulté à la demande
  puis à la confirmation. Les accès sont révoqués chez les fournisseurs OAuth, puis tout part en cascade (sessions, passkeys, secrets 2FA...).
  C'est une suppression définitive : les données de ton produit se nettoient dans `OnUserDeleted`. Support/administration :
  `auth.DeleteUser(ctx, userID)` (sans mot de passe, hooks appliqués).
- **Export** : tout ce qu'authgo conserve (profil, méthodes de connexion, sessions avec IP et navigateur, passkeys, état 2FA, journal des messages),
  **sans aucun secret** (ni hash, ni jeton, ni clé, ni secret TOTP), plus les données de ton produit via `ExportData`. Aussi disponible côté
  serveur : `auth.ExportUserData(ctx, userID)`.

## Rotation des clés de chiffrement

Les secrets TOTP et les tokens des fournisseurs OAuth sont chiffrés (AES-256-GCM). Chaque secret porte l'identifiant de sa clé, donc changer de clé
ne casse rien :

1. Mets la **nouvelle** clé dans `EncryptionKey` / `TokenEncryptionKey` et l'**ancienne** dans `PreviousEncryptionKeys` / `PreviousTokenEncryptionKeys`.
2. Déploie : tout continue de fonctionner (les anciennes données restent lisibles).
3. Lance `report, err := auth.RotateEncryptionKeys(ctx)` : il ré-chiffre avec la nouvelle clé, par pages, sans verrou long, sans jamais écraser
   une ligne modifiée entre-temps. Idempotent et reprenable (tu peux l'interrompre, le relancer, ou le lancer pendant que le service tourne).
4. Quand une 2ᵉ passe donne `report.Done()` (rien n'a plus besoin de l'ancienne clé), retire-la de la config.

`report.TwoFactor` / `report.OAuthTokens` comptent `Rotated`, `AlreadyCurrent`, `Unreadable` (illisible avec les clés connues : il manque une
ancienne clé, rien n'est modifié) et `Skipped` (modifié en parallèle : relance). Les secrets écrits avant l'introduction du trousseau (sans
identifiant de clé) sont lus, puis convertis par la rotation. Les mots de passe, jetons de session et codes de secours sont des hash, pas des
données chiffrées : ils ne sont pas concernés.

## Hooks (à la place d'un système de plugins)

```go
Hooks: authgo.Hooks{
    BeforeUserCreate: func(ctx context.Context, d authgo.UserDraft) error {      // email ou "oauth:google"...
        if !invited(d.Email) { return authgo.NewError(403, "INVITATION_REQUIRED", "Invitation requise") }
        return nil                                                              // toute autre erreur => USER_CREATION_REJECTED
    },
    OnUserCreated:    func(ctx context.Context, u authgo.User) error { /* créer la boutique... */ return nil },
    OnSessionCreated: func(ctx context.Context, e authgo.SessionEvent) error { /* journal de connexions... */ return nil },
},
```

`BeforeUserCreate` s'applique à toutes les voies de création (email, OAuth, ID token). Les erreurs de `OnUserCreated` et
`OnSessionCreated` sont loggées sans annuler l'opération.

## Référence complète `Config`

Tous les champs optionnels prennent des valeurs par défaut sûres dans `authgo.New(cfg)`.

### Racine (`authgo.Config`)
- `DB` (`DB`, **requis**) : `*pgxpool.Pool`, `*pgx.Conn` ou `pgx.Tx`.
- `IDKey` (`[]byte`, **requis** si `qt.SetIDKey` non appelé) : clé >= 16 octets pour encoder les IDs opaques `qt.ID` (base58 de 11 caractères).
- `BaseURL` (`string`, **requis**) : URL absolue du serveur API (ex. `"https://api.monsaas.com"`).
- `BasePath` (`string`, défaut `"/api/auth"`) : préfixe HTTP sur lequel l'API est montée.
- `TrustedOrigins` (`[]string`) : origines front autorisées (CORS, CSRF et validation des redirections). L'origine de `BaseURL` est toujours de confiance.
- `TrustProxyHeaders` (`bool`, défaut `false`) : lit l'IP client depuis `X-Real-IP` puis `X-Forwarded-For` depuis la droite. À activer uniquement derrière un reverse proxy/CDN contrôlé.
- `TrustedProxyCount` (`int`, défaut `1` si `TrustProxyHeaders=true`) : nombre de proxies de confiance traversés pour lire `X-Forwarded-For` depuis la droite.
- `Logger` (`*slog.Logger`, défaut `slog.Default()`) : logger structuré.

### `Session` (`SessionConfig`) & `Cookie` (`CookieConfig`)
- `Session.ExpiresIn` (`time.Duration`, défaut `7 * 24h`) : durée de vie d'une session.
- `Session.UpdateAge` (`time.Duration`, défaut `24h`) : délai avant prolongation glissante de la session.
- `Cookie.Name` (`string`, défaut `"auth_session"`, préfixé `__Secure-` en `https`).
- `Cookie.Domain` (`string`, défaut vide) : ex. `".monsaas.com"` pour partager entre sous-domaines.
- `Cookie.SameSite` (`http.SameSite`, défaut `http.SameSiteLaxMode`) : `SameSiteNoneMode` exige `BaseURL` en `https`.

### `EmailAndPassword` (`EmailAndPasswordConfig`)
- `Disabled` (`bool`, défaut `false`) : désactive `/sign-up/email`, `/sign-in/email`, `/change-password`, `/request-password-reset`, `/reset-password` (`503 EMAIL_PASSWORD_UNAVAILABLE`).
- `MinPasswordLength` (`int`, défaut `8`) · `MaxPasswordLength` (`int`, défaut `128`).
- `Argon2` (`Argon2Config`) : `Memory` (`uint32` KiB, défaut `19*1024`, max `512*1024`), `Time` (`uint32`, défaut `2`, max `16`), `Threads` (`uint8`, défaut `1`, max `16`).
- `RequireEmailVerification` (`bool`, défaut `false`) : refuse la connexion tant que l'email n'est pas vérifié (exige `SendVerificationEmail`).
- `SendVerificationOnSignUp` (`bool`, défaut `false`) : envoie le lien de vérification à l'inscription (implicite si `RequireEmailVerification`).
- `DisableAutoSignIn` (`bool`, défaut `false`) : n'ouvre pas de session automatiquement après `/sign-up/email`.
- `ResetPasswordTokenExpiresIn` (`time.Duration`, défaut `1h`) · `VerificationTokenExpiresIn` (`time.Duration`, défaut `24h`) · `ChangeEmailTokenExpiresIn` (`time.Duration`, défaut `1h`).
- `SendResetPassword`, `SendVerificationEmail`, `SendChangeEmailVerification`, `SendEmailChangedNotice` : callbacks async d'envoi d'emails.

### `RateLimit` (`RateLimitConfig`)
- `Disabled` (`bool`, défaut `false`) : désactive le rate limiting HTTP et le verrouillage par compte.
- `Window` (`time.Duration`, défaut `1m`) · `Max` (`int`, défaut `10`) : requêtes par fenêtre, par `IP + route`.
- `AccountWindow` (`time.Duration`, défaut `15m`) · `AccountMax` (`int`, défaut `10`) : échecs max avant blocage temporaire par compte (`signIn`, `changePassword`, `verifyTOTP`).
- `Store` (`RateLimitStore`, défaut `nil`) : backend optionnel partagé (`Allow`, `Blocked`, `Reset`) pour déploiement multi-instances (si `nil`, store mémoire borné à 100 000 clés).

### `OAuth` (`OAuthConfig`)
- `Providers` (`[]OAuthProvider`) : ex. `Google(id, secret)`, `GitHub(id, secret)`, `Apple(bundleIDs...)`, `AppleWeb(servicesID, teamID, keyID, pem)`, ou fournisseur custom.
- `StoreTokens` (`bool`, défaut `false`) : stocke `access_token` et `refresh_token` chiffrés AES-256-GCM.
- `TokenEncryptionKey` (`[]byte`, 32 octets, requis si `StoreTokens=true`) · `PreviousTokenEncryptionKeys` (`[][]byte`) : rotation de clés.
- `HTTPClient` (`*http.Client`, défaut timeout `10s`) : client utilisé pour les échanges OAuth, profils, JWKS et révocations.

### `TwoFactor` (`TwoFactorConfig`) & `Passkey` (`PasskeyConfig`)
- `TwoFactor.Enabled` (`bool`, défaut `false`) · `Issuer` (`string`, défaut hôte de `BaseURL`).
- `TwoFactor.EncryptionKey` (`[]byte`, 32 octets, requis si `Enabled=true`) · `PreviousEncryptionKeys` (`[][]byte`).
- `TwoFactor.TrustDeviceExpiresIn` (`time.Duration`, défaut `30 * 24h`) · `DisableTrustedDevices` (`bool`, défaut `false`).
- `TwoFactor.SendOTP` (callback email OTP) · `OTPExpiresIn` (`time.Duration`, défaut `5m`).
- `Passkey.Enabled` (`bool`, défaut `false`) · `RPID` (défaut hôte de `RPOrigins[0]`) · `RPName` (défaut `RPID`) · `RPOrigins` (défaut `TrustedOrigins`).

### `SMS`, `PhoneLogin`, `MagicLink`, `Account` & `Hooks`
- `SMS` : `Send` (active le SMS), `Channels` (`["sms"]`, option `"whatsapp"`), `CodeExpiresIn` (`10m`), `MaxPerUserPerHour` (`5`), `MaxPerPhonePerDay` (`10`).
- `PhoneLogin` : `Enabled` (exige `SMS.Send`), `AutoSignUp` (`bool`), `CodeExpiresIn` (`5m`), `MaxPerIPPerHour` (`20`).
- `MagicLink` : `Send` (active la feature), `ExpiresIn` (`15m`), `Cooldown` (`30s`), `AutoSignUp` (`bool`).
- `Account` : `SendDeleteConfirmation` (optionnel), `DeleteTokenExpiresIn` (`1h`), `FreshSessionAge` (`10m`).
- `Hooks` : `BeforeUserCreate`, `OnUserCreated`, `OnSessionCreated`, `BeforeUserDelete`, `OnUserDeleted`, `ExportData`.

## Endpoints (sous `/api/auth`)

| Méthode | Route | Auth |
|---|---|---|
| POST | `/sign-up/email`, `/sign-in/email` | non |
| POST | `/sign-out` | cookie/bearer |
| GET | `/get-session` (renvoie `null` si absente) | non |
| GET | `/list-sessions` · POST `/revoke-session` `{id}`, `/revoke-other-sessions` | oui |
| POST | `/change-password`, `/update-user` | oui |
| POST | `/request-password-reset`, `/reset-password` | non |
| POST | `/send-verification-email` · GET `/verify-email?token=` | non |
| POST | `/sign-in/oauth` → `{url}` · GET/POST `/oauth/callback/{provider}` · GET `/oauth/callback/{provider}/complete` | non |
| POST | `/sign-in/oauth/id-token` (mobile) | non |
| POST | `/link-oauth`, `/link-oauth/id-token`, `/unlink-account` → `{status, revoked}` · GET `/list-accounts` | oui |
| POST | `/two-factor/enable`, `/confirm`, `/disable`, `/regenerate-backup-codes` | oui |
| POST | `/two-factor/verify`, `/two-factor/send-otp` (`channel` : email, sms ou whatsapp) | challenge en cours |
| POST | `/phone/send-code`, `/phone/verify`, `/phone/remove` | oui |
| POST | `/sign-in/magic-link` · `/magic-link/verify` | non |
| POST | `/sign-in/phone/send-code` · `/sign-in/phone/verify` | non |
| POST | `/change-email`, `/delete-account`, `/export-data` | oui |
| POST | `/change-email/confirm`, `/delete-account/confirm` (jeton reçu par email) | non |
| POST | `/passkey/login/begin`, `/passkey/login/finish` | non |
| POST | `/passkey/register/begin`, `/register/finish`, `/rename`, `/delete` · GET `/passkey/list` | oui |

## Sécurité intégrée

- **Identifiants opaques (`qt.ID`)** : clés primaires et étrangères `bigint` en base, sérialisées en chaînes base58 de 11 caractères en JSON et URLs via `Config.IDKey` (pas d'énumération d'IDs).
- **Mots de passe** : argon2id (défauts OWASP `19 MiB, t=2, p=1`, personnalisables et bornés via `EmailAndPassword.Argon2`), comparaison en temps constant, faux hash si l'email n'existe pas. `EmailAndPassword.Disabled: true` désactive complètement la connexion/inscription par mot de passe.
- **Sessions** : token aléatoire 256 bits, **seul son hash SHA-256 est en base** ; cookie HttpOnly, SameSite=Lax, Secure en https ; prolongation glissante ; ancienne session supprimée à la connexion. En mode bearer, aucun cookie n'est posé.
- **CSRF / CORS** : les requêtes non-GET doivent venir d'une origine de confiance (ou n'avoir aucun cookie de session). Redirections (`callbackURL`, `redirectTo`) limitées aux origines de confiance.
- **Reset / vérification** : tokens à usage unique, hashés, consommés atomiquement ; le reset révoque toutes les sessions. Pas d'énumération d'emails.
- **OAuth** : PKCE (S256), `state` à usage unique hashé et **lié au navigateur par un cookie** (anti login-CSRF), 10 min. Client HTTP personnalisable via `OAuth.HTTPClient`. Un email non vérifié par le fournisseur ne lie jamais un compte existant ; si le compte existant n'avait jamais vérifié son email (squat possible), son mot de passe, ses sessions et ses tokens sont supprimés avant liaison. Par défaut, les tokens du fournisseur ne sont pas conservés (sauf `OAuth.StoreTokens: true`).
- **ID token** (golang-jwt) : RS256 uniquement (pas de `none`, pas de HS256), expiration obligatoire, émetteur, audience, nonce.
- **Retour Apple (`form_post`)** : seule exception à la règle CSRF (POST cross-site) ; protégé par le `state` à usage unique + le cookie de liaison, et la session n'est ouverte qu'au GET suivant, relié par un billet de 2 min à usage unique.
- **Tokens du fournisseur** : chiffrés AES-256-GCM, liés au compte (données associées), jamais renvoyés par l'API ; révoqués chez le fournisseur au déliement ; rafraîchis une seule fois à la fois (bail en base).
- **SMS** : numéros stockés seulement une fois vérifiés, plafonds d'envoi en base, destination masquée dans les réponses, code à usage unique et limité à 5 essais.
- **2FA** : secret TOTP chiffré (AES-256-GCM) ; un code ne sert qu'une fois ; codes de secours hashés et à usage unique ; challenge de 10 min / 5 essais ; aucune session ni donnée utilisateur avant le code. Fail-closed : si `TwoFactor` est désactivé alors que des comptes l'utilisent, leur connexion est refusée, jamais contournée.
- **Passkeys** : défi à usage unique (5 min), origine et rpId vérifiés, détection de clonage par compteur, user handle contrôlé.
- **Lien magique / téléphone** : jeton et code hashés, usage unique (atomique), expiration, 5 essais pour un code, délai minimal entre deux envois, aucune énumération de comptes, anti-squat d'email, plafonds d'envoi en base (numéro, IP, utilisateur). La 2FA s'applique à ces connexions comme aux autres.
- **Email, suppression, export** : mot de passe exigé s'il y en a un (ou TOTP si 2FA sans mot de passe ; session récente pour supprimer sans mot de passe/confirmation) ; confirmation en deux temps via ton front (un scanner d'emails ne déclenche rien) ; liens de reset invalidés au changement d'email ; hook de refus avant toute suppression ; export sans aucun secret.
- **Rotation des clés** : chaque secret chiffré porte l'identifiant de sa clé, la rotation est idempotente et n'écrase jamais une écriture concurrente.
- **Rate limit & lockout par compte** : limitation en mémoire bornée (ou via un `RateLimitConfig.Store` partagé type Redis) sur les endpoints sensibles, plus blocage temporaire par compte après échecs répétés (`AccountWindow` / `AccountMax`).

## Recommandations production (CDN, reverse proxy & multi-instances)

- **CDN / Reverse proxy (`TrustProxyHeaders` et `TrustedProxyCount`)** :
  - N'active `TrustProxyHeaders: true` **que** si l'application n'est joignable qu'à travers ton proxy/CDN (sinon un client peut forger son IP).
  - Règle `TrustedProxyCount` au nombre exact de proxies de confiance traversés (ex. `1` derrière Nginx seul, `2` derrière Cloudflare + Nginx) : `authgo` lit `X-Real-IP` (si valide) en priorité, puis `X-Forwarded-For` **depuis la droite** pour ignorer tout préfixe injecté par le client.
- **Rate limit au niveau du CDN / WAF** :
  - Place un rate limit IP en bordure (Cloudflare, Nginx `limit_req`, Caddy, Envoy) sur `/api/auth/*` — en particulier `/sign-in/email`, `/sign-up/email` et `/change-password` — afin d'absorber les rafales avant qu'elles n'atteignent Go ou Argon2id (~19 MiB par vérification).
  - Configure le CDN pour **ne jamais mettre en cache** les routes `/api/auth/*` (en plus du `Cache-Control: no-store` renvoyé par `authgo`) et pour transmettre les cookies d'auth (`auth_session`, `auth_2fa`, `auth_oauth_state`, `auth_trusted_device`) ainsi que les en-têtes `Origin` et `X-Auth-Bearer`.
- **Déploiement multi-instances (`RateLimitConfig.Store`)** :
  - Le store en mémoire par défaut est borné (100 000 clés max) et isolé par processus.
  - Si tu déploies plusieurs réplicas derrière un load balancer, implémente l'interface optionnelle `RateLimitStore` (`Allow`, `Blocked`, `Reset`) sur Redis ou PostgreSQL pour partager les compteurs par IP et le verrouillage par compte entre toutes les instances.

## Tests

Les tests d'intégration tournent contre un vrai PostgreSQL :

```bash
TEST_DATABASE_URL=postgres://user:pass@localhost/authgo_test go test -race ./...
```

⚠️ Le schéma `public` de cette base est **supprimé puis recréé** à chaque test : utilise une base dédiée.
Sans `TEST_DATABASE_URL`, ils sont ignorés. Ils couvrent aussi bien les flux nominaux que les attaques
(rejeu, CSRF, login CSRF, ID token falsifié, passkey clonée, squat d'email...) ; un authentificateur WebAuthn
logiciel et un faux fournisseur OpenID sont fournis dans les fichiers `*_test.go`.

## Pas (encore) géré

- **Organisations, rôles, invitations** : volontairement absents. authgo identifie l'utilisateur (`user.id`) ; ton produit y rattache boutiques, équipes et permissions (utilise `Hooks.OnUserCreated` / `OnUserDeleted` / `ExportData` pour rester cohérent).
- **Opérateur SMS / WhatsApp** : authgo n'embarque aucun fournisseur ; tu fournis `SMS.Send` (le texte, la langue et le modèle WhatsApp approuvé sont à toi).
- **Plafonds SMS** : appliqués par une requête SQL unique mais sans verrou : sous très forte concurrence, quelques envois peuvent dépasser un plafond d'un cran. La limite par IP des endpoints reste en place.
- **Numéros recyclés** : un opérateur peut réattribuer un numéro ; le nouveau titulaire peut alors ouvrir l'ancien compte. Pour un produit sensible, combine avec la 2FA ou une passkey.
- **Suppression définitive** : pas de corbeille ni de délai de grâce (à construire dans `BeforeUserDelete` / `OnUserDeleted` si tu en veux un).
- **Définir un mot de passe** : pas d'endpoint dédié ; la réinitialisation de mot de passe en crée un pour un compte qui n'en a pas (le lien prouve l'email).
- **Rate limit par défaut en mémoire** : par processus (implémente `RateLimitConfig.Store` pour partager les compteurs entre instances). Les envois de SMS, eux, sont plafonnés en base.
- **Système de plugins** : voir les hooks ; pour de nouvelles routes, monte les tiennes à côté avec `auth.Middleware`.
- **WebAuthn comme second facteur seul** : une passkey remplace le mot de passe, elle ne s'ajoute pas au TOTP.
- **Contrôle des mots de passe compromis**, métriques : non inclus.
