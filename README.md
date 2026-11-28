# authgo

Authentification pour backends Go (`net/http` + PostgreSQL/pgx) avec un client TypeScript, dans l'esprit de better-auth.

| Fonction | |
|---|---|
| Email + mot de passe | inscription, connexion, changement, reset, vérification d'email |
| Sessions | cookie HttpOnly (web) ou jeton bearer (mobile), multi-sessions, révocation |
| OAuth | Google, GitHub, Apple ou ton fournisseur (Authorization Code + PKCE), liaison de comptes, tokens du fournisseur stockés chiffrés et rafraîchis |
| Mobile | connexion native par ID token (Google, Apple) |
| 2FA | TOTP + codes de secours + code par email ou SMS + « faire confiance à cet appareil » |
| Passkeys | WebAuthn (Face ID, Touch ID, Windows Hello, clés de sécurité), sans mot de passe |

## Installation

Nécessite Go 1.26+ (dépendances : pgx, golang.org/x/crypto, go-webauthn, golang-jwt).

```bash
go get github.com/noobmaisfier/authgo
go mod tidy
```

## Go : démarrage rapide

```go
auth, err := authgo.New(authgo.Config{
    DB:             pool,                                  // *pgxpool.Pool
    BaseURL:        "https://api.monsaas.com",
    TrustedOrigins: []string{"https://app.monsaas.com"},   // front : CORS + CSRF + redirections
    EmailAndPassword: authgo.EmailAndPasswordConfig{
        SendResetPassword: func(ctx context.Context, m authgo.EmailPayload) error { /* Resend, SES... */ return nil },
    },
})
authgo.Migrate(ctx, pool)       // idempotent ; ou copie migrations/*.sql dans tes propres migrations
auth.StartCleanup(ctx, time.Hour) // purge périodique des sessions, tokens, challenges et logs SMS expirés
auth.Mount(mux)                 // /api/auth/*

mux.Handle("GET /api/me", auth.RequireAuth(handler))   // authgo.FromContext(r.Context()).User
```

Exemple complet et exécutable : `example/main.go`.

## TypeScript

```bash
npm install https://github.com/noobmaisfier/authgo/releases/download/v0.1.0/authgo-client-0.1.0.tgz
```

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
// désactivation : mot de passe exigé (ou code TOTP pour un compte OAuth sans mot de passe)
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
| POST | `/two-factor/verify`, `/two-factor/send-otp` (`channel`: email ou sms) | challenge en cours |
| POST | `/phone/send-code`, `/phone/verify`, `/phone/remove` | oui |
| POST | `/passkey/login/begin`, `/passkey/login/finish` | non |
| POST | `/passkey/register/begin`, `/register/finish`, `/rename`, `/delete` · GET `/passkey/list` | oui |

## Sécurité intégrée

- **Mots de passe** : argon2id (paramètres OWASP), comparaison en temps constant, faux hash si l'email n'existe pas.
- **Sessions** : token aléatoire 256 bits, **seul son hash SHA-256 est en base** ; cookie HttpOnly, SameSite=Lax, Secure en https ; prolongation glissante ; ancienne session supprimée à la connexion. En mode bearer, aucun cookie n'est posé.
- **CSRF / CORS** : les requêtes non-GET doivent venir d'une origine de confiance (ou n'avoir aucun cookie d'authentification : session, challenge 2FA ou état OAuth). Redirections (`callbackURL`, `redirectTo`) limitées aux origines de confiance.
- **Reset / vérification** : tokens à usage unique, hashés, consommés atomiquement ; le reset révoque toutes les sessions. Pas d'énumération d'emails.
- **OAuth** : PKCE (S256), `state` à usage unique hashé et **lié au navigateur par un cookie** (anti login-CSRF), 10 min. Un email non vérifié par le fournisseur ne lie jamais un compte existant ; si le compte existant n'avait jamais vérifié son email (squat possible), son mot de passe, ses sessions et ses tokens sont supprimés avant liaison. Par défaut, les tokens du fournisseur ne sont pas conservés (sauf avec `StoreTokens: true`).
- **ID token** (golang-jwt) : RS256 uniquement (pas de `none`, pas de HS256), expiration obligatoire, émetteur, audience, nonce.
- **Retour Apple (`form_post`)** : seule exception à la règle CSRF (POST cross-site) ; protégé par le `state` à usage unique + le cookie de liaison, et la session n'est ouverte qu'au GET suivant, relié par un billet de 2 min à usage unique.
- **Tokens du fournisseur** : chiffrés AES-256-GCM, liés au compte (données associées), jamais renvoyés par l'API ; révoqués chez le fournisseur au déliement ; rafraîchis une seule fois à la fois (bail en base).
- **SMS** : numéros stockés seulement une fois vérifiés, plafonds d'envoi en base, destination masquée dans les réponses, code à usage unique et limité à 5 essais.
- **2FA** : secret TOTP chiffré (AES-256-GCM) ; un code ne sert qu'une fois ; codes de secours hashés et à usage unique ; challenge de 10 min / 5 essais ; aucune session ni donnée utilisateur avant le code. Fail-closed : si `TwoFactor` est désactivé alors que des comptes l'utilisent, leur connexion est refusée, jamais contournée.
- **Passkeys** : défi à usage unique (5 min), origine et rpId vérifiés, détection de clonage par compteur, user handle contrôlé.
- **Rate limit** en mémoire sur les endpoints sensibles (avec plusieurs instances, ajoute une limite côté proxy).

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

- **Opérateur SMS** : authgo n'embarque aucun fournisseur de SMS ; tu fournis `SMS.Send`.
- **Plafonds SMS** : appliqués par une requête SQL unique mais sans verrou : sous très forte concurrence sur un même utilisateur, quelques envois
  peuvent dépasser le plafond d'un cran. La limite par IP des endpoints reste en place.
- **Système de plugins** : voir les hooks ; pour de nouvelles routes, monte les tiennes à côté avec `auth.Middleware`.
- **WebAuthn comme second facteur seul** : une passkey remplace le mot de passe, elle ne s'ajoute pas au TOTP.
- **Connexion par SMS** (sans mot de passe) : le téléphone sert ici de canal de récupération 2FA, pas de méthode de connexion.
