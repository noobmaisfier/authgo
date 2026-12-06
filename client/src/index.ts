import type {
  Account,
  AuthError,
  Passkey,
  AuthErrorCode,
  AuthResponse,
  DeleteAccountResponse,
  PhoneChannel,
  UserExport,
  Result,
  Session,
  SessionData,
  SessionState,
  SignInResponse,
  StatusResponse,
  TwoFactorSetup,
  User,
} from "./types.js";

export * from "./types.js";

/** Stockage du token en mode "bearer" (ex. SecureStore sur React Native). */
export interface TokenStorage {
  get(): string | null | Promise<string | null>;
  set(token: string): void | Promise<void>;
  remove(): void | Promise<void>;
  /** Optionnel : mémorise le jeton « appareil de confiance » (2FA) entre les connexions. */
  getTrustedDevice?(): string | null | Promise<string | null>;
  setTrustedDevice?(token: string): void | Promise<void>;
}

export interface AuthClientOptions {
  /** URL de l'API, ex. "https://api.monsaas.com". */
  baseURL: string;
  /** Doit correspondre au BasePath du serveur. Défaut "/api/auth". */
  basePath?: string;
  /**
   * "cookie" (défaut) : cookie HttpOnly, recommandé pour les navigateurs.
   * "bearer" : token dans l'en-tête Authorization (mobile, scripts, front cross-site sans cookies).
   */
  mode?: "cookie" | "bearer";
  /** Mode bearer : défaut localStorage si disponible, sinon mémoire. */
  tokenStorage?: TokenStorage;
  fetch?: typeof fetch;
  /** En-têtes additionnels (ex. tracing). */
  headers?: Record<string, string> | (() => Record<string, string>);
}

export interface SignUpEmailInput {
  name: string;
  email: string;
  password: string;
  /** Page front vers laquelle le lien de vérification d'email redirige. */
  callbackURL?: string;
}

export interface OAuthInput {
  /** Identifiant du fournisseur configuré côté serveur : "google", "github"... */
  provider: string;
  /** Où revenir après succès. Défaut : la page courante. */
  callbackURL?: string;
  /** Où revenir en cas d'erreur : l'URL reçoit ?error=CODE (ex. ACCOUNT_NOT_LINKED). */
  errorCallbackURL?: string;
  /** Où envoyer un utilisateur qui vient d'être créé (onboarding). */
  newUserCallbackURL?: string;
  /** Redirige automatiquement le navigateur (défaut true). Mettre false pour récupérer l'URL. */
  redirect?: boolean;
}

export interface IDTokenInput {
  /** "google", "apple"... (configuré côté serveur). */
  provider: string;
  /** ID token obtenu via le SDK natif (Google Sign-In, Sign in with Apple...). */
  idToken: string;
  /** Le nonce passé au SDK : recommandé, le serveur vérifie qu'il correspond. */
  nonce?: string;
  /** Apple ne met pas le nom dans le token : transmets-le à la première connexion. */
  name?: string;
}

export interface AuthClient {
  signUp: { email(input: SignUpEmailInput): Promise<Result<AuthResponse>> };
  signIn: {
    /** Si le compte a la 2FA, `data` vaut `{ twoFactorRequired: true }` : appelle ensuite twoFactor.verify. */
    email(input: { email: string; password: string }): Promise<Result<SignInResponse>>;
    /** Connexion native mobile (ID token Google/Apple). Fonctionne en mode bearer et cookie. */
    idToken(input: IDTokenInput): Promise<Result<SignInResponse>>;
    /**
     * Envoie un lien de connexion par email (réponse identique que l'adresse soit connue ou non). Le lien ouvre ta
     * page front (callbackURL, défaut {origine}/magic-link) avec ?token=... : cette page appelle `magicLink.verify`.
     */
    magicLink(input: { email: string; name?: string; callbackURL?: string }): Promise<Result<StatusResponse>>;
    /** Connexion par numéro de téléphone : un code est envoyé par SMS ou WhatsApp, puis saisi. */
    phone: {
      sendCode(input: { phone: string; channel?: PhoneChannel }): Promise<Result<StatusResponse>>;
      /** `name` sert si le compte est créé par cette connexion. Même résultat qu'une connexion (peut demander la 2FA). */
      verify(input: { phone: string; code: string; name?: string }): Promise<Result<SignInResponse>>;
    };
    /**
     * Connexion par passkey (Face ID, Touch ID, Windows Hello...) : aucun email ni mot de passe à saisir.
     * Navigateur uniquement. Pas de 2FA ensuite (une passkey est déjà multi-facteur).
     */
    passkey(): Promise<Result<AuthResponse>>;
    /** OAuth : redirige vers le fournisseur. Exige le mode "cookie". */
    oauth(input: OAuthInput): Promise<Result<{ url: string }>>;
  };
  passkey: {
    /** Ajoute une passkey au compte connecté. `password` est exigé si le compte en a un (ou `code` TOTP si 2FA sans mot de passe). */
    register(input?: { name?: string; password?: string; code?: string }): Promise<Result<{ passkey: Passkey }>>;
    list(): Promise<Result<Passkey[]>>;
    rename(input: { id: string; name: string; password?: string; code?: string }): Promise<Result<StatusResponse>>;
    /** Refuse de supprimer la dernière méthode de connexion du compte. */
    delete(input: { id: string; password?: string; code?: string }): Promise<Result<StatusResponse>>;
  };
  /** Lie un fournisseur au compte connecté depuis une app mobile (ID token). */
  linkIdToken(input: IDTokenInput & { password?: string; code?: string }): Promise<Result<StatusResponse>>;
  twoFactor: {
    /** Démarre la configuration : affiche `totpURI` en QR code, puis appelle confirm. */
    enable(input?: { password?: string }): Promise<Result<TwoFactorSetup>>;
    /** Active la 2FA avec le premier code affiché par l'application. */
    confirm(input: { code: string }): Promise<Result<StatusResponse>>;
    disable(input?: { password?: string; code?: string }): Promise<Result<StatusResponse>>;
    regenerateBackupCodes(input?: { password?: string; code?: string }): Promise<Result<{ backupCodes: string[] }>>;
    /**
     * Termine une connexion en attente de 2FA. `backup: true` pour un code de secours.
     * `trustDevice: true` : plus de code sur cet appareil pendant 30 jours (durée réglable côté serveur).
     */
    verify(input: { code: string; backup?: boolean; otp?: boolean; trustDevice?: boolean }): Promise<Result<AuthResponse>>;
    /**
     * Envoie un code à 6 chiffres par email ou SMS (si le serveur l'a configuré) à un utilisateur qui a perdu
     * son application et ses codes de secours. Le SMS exige un numéro vérifié (`client.phone`).
     * `sentTo` est la destination masquée à afficher. Saisie ensuite avec verify({ code, otp: true }).
     */
    sendOtp(input?: { channel?: "email" | PhoneChannel }): Promise<Result<{ status: boolean; sentTo?: string }>>;
  };
  /** Lie un fournisseur au compte connecté (même mécanique que signIn.oauth). */
  linkOAuth(input: OAuthInput & { password?: string; code?: string }): Promise<Result<{ url: string }>>;
  listAccounts(): Promise<Result<Account[]>>;
  /** Termine une connexion par lien magique (appelé par ta page front avec le `token` de l'URL). */
  magicLink: { verify(input: { token: string }): Promise<Result<SignInResponse>> };
  /**
   * Change l'email du compte : un lien est envoyé à la NOUVELLE adresse (page front -> confirmEmailChange). Sert aussi à
   * ajouter un email à un compte créé par téléphone. `password` est exigé si le compte en a un.
   */
  changeEmail(input: { newEmail: string; password?: string; code?: string; callbackURL?: string }): Promise<Result<StatusResponse>>;
  confirmEmailChange(input: { token: string }): Promise<Result<{ user: User }>>;
  /**
   * Supprime le compte. Selon la configuration du serveur : suppression immédiate (`deleted`), ou envoi d'un email de
   * confirmation (`confirmationSent`, puis confirmDeleteAccount). Sans mot de passe, la session doit être récente
   * (SESSION_NOT_FRESH sinon : reconnecte l'utilisateur).
   */
  deleteAccount(input?: { password?: string; code?: string; callbackURL?: string }): Promise<Result<DeleteAccountResponse>>;
  confirmDeleteAccount(input: { token: string }): Promise<Result<DeleteAccountResponse>>;
  /** Exporte les données de l'utilisateur (JSON). `password` est exigé si le compte en a un. */
  exportData(input?: { password?: string; code?: string }): Promise<Result<UserExport>>;
  /** `revoked` : l'accès a aussi été révoqué chez le fournisseur (faux si le serveur ne stocke pas ses tokens). */
  unlinkAccount(input: { id: string; password?: string; code?: string }): Promise<Result<{ status: boolean; revoked: boolean }>>;
  /** Numéro de téléphone vérifié par SMS (canal de récupération 2FA). Les envois sont plafonnés côté serveur. */
  phone: {
    /** Envoie un code au numéro (format international). `password` est exigé si le compte en a un. */
    sendCode(input: { phone: string; password?: string; code?: string; channel?: PhoneChannel }): Promise<Result<StatusResponse>>;
    /** Enregistre le numéro sur le compte avec le code reçu (5 essais). */
    verify(input: { code: string }): Promise<Result<StatusResponse>>;
    remove(input?: { password?: string; code?: string }): Promise<Result<StatusResponse>>;
  };
  signOut(): Promise<Result<StatusResponse>>;
  getSession(): Promise<Result<SessionData | null>>;
  listSessions(): Promise<Result<Session[]>>;
  revokeSession(input: { id: string }): Promise<Result<StatusResponse>>;
  revokeOtherSessions(): Promise<Result<StatusResponse>>;
  changePassword(input: {
    currentPassword: string;
    newPassword: string;
    revokeOtherSessions?: boolean;
  }): Promise<Result<StatusResponse>>;
  updateUser(input: { name?: string; image?: string | null }): Promise<Result<{ user: User }>>;
  requestPasswordReset(input: { email: string; redirectTo?: string }): Promise<Result<StatusResponse>>;
  resetPassword(input: { token: string; newPassword: string }): Promise<Result<StatusResponse>>;
  sendVerificationEmail(input: { email: string; callbackURL?: string }): Promise<Result<StatusResponse>>;
  verifyEmail(input: { token: string }): Promise<Result<StatusResponse>>;
  /** Store réactif de la session (utilisé par le hook React `useSession`). */
  session: {
    get(): SessionState;
    subscribe(listener: () => void): () => void;
    refresh(): Promise<void>;
    ensureLoaded(): void;
  };
}

const TOKEN_KEY = "authgo.token";
const TRUSTED_DEVICE_KEY = "authgo.trustedDevice";

// --- WebAuthn : conversions base64url <-> ArrayBuffer (le serveur échange du JSON) ---------------

function b64urlToBuffer(s: string): ArrayBuffer {
  const base64 = s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=");
  const bin = atob(base64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function bufferToB64url(buf: ArrayBuffer | null | undefined): string | undefined {
  if (!buf) return undefined;
  let bin = "";
  for (const b of new Uint8Array(buf)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

interface JSONDescriptor {
  id: string;
  type: PublicKeyCredentialType;
  transports?: AuthenticatorTransport[];
}

function decodeDescriptors(list?: JSONDescriptor[]): PublicKeyCredentialDescriptor[] | undefined {
  return list?.map((d) => ({ ...d, id: b64urlToBuffer(d.id) }));
}

const passkeysSupported = () =>
  typeof window !== "undefined" && typeof navigator !== "undefined" && !!navigator.credentials && "PublicKeyCredential" in window;

// Une annulation (NotAllowedError) ou un navigateur non compatible deviennent des erreurs normales.
function webAuthnFailure<T>(e: unknown): Result<T> {
  const name = e instanceof DOMException ? e.name : "";
  if (name === "NotAllowedError" || name === "AbortError") {
    return fail({ code: "PASSKEY_CANCELLED", message: "Opération annulée", status: 0 });
  }
  return fail({ code: "UNKNOWN_ERROR", message: e instanceof Error ? e.message : "Erreur WebAuthn", status: 0 });
}

function defaultTokenStorage(): TokenStorage {
  try {
    if (typeof localStorage !== "undefined") {
      return {
        get: () => localStorage.getItem(TOKEN_KEY),
        set: (t) => localStorage.setItem(TOKEN_KEY, t),
        remove: () => localStorage.removeItem(TOKEN_KEY),
        getTrustedDevice: () => localStorage.getItem(TRUSTED_DEVICE_KEY),
        setTrustedDevice: (t) => localStorage.setItem(TRUSTED_DEVICE_KEY, t),
      };
    }
  } catch {
    // accès au stockage refusé : repli sur la mémoire
  }
  let token: string | null = null;
  let trusted: string | null = null;
  return {
    get: () => token,
    set: (t) => {
      token = t;
    },
    remove: () => {
      token = null;
    },
    getTrustedDevice: () => trusted,
    setTrustedDevice: (t) => {
      trusted = t;
    },
  };
}

function fail<T>(error: AuthError): Result<T> {
  return { data: null, error };
}

export function createAuthClient(options: AuthClientOptions): AuthClient {
  const baseURL = options.baseURL.replace(/\/+$/, "");
  const basePath = "/" + (options.basePath ?? "/api/auth").replace(/^\/+|\/+$/g, "");
  const mode = options.mode ?? "cookie";
  const storage = mode === "bearer" ? (options.tokenStorage ?? defaultTokenStorage()) : null;
  const fetchImpl: typeof fetch = options.fetch ?? ((...args) => globalThis.fetch(...args));

  async function request<T>(
    method: "GET" | "POST",
    path: string,
    opts: { body?: unknown; query?: Record<string, string> } = {},
  ): Promise<Result<T>> {
    let url = baseURL + basePath + path;
    if (opts.query) url += "?" + new URLSearchParams(opts.query).toString();

    const extra = typeof options.headers === "function" ? options.headers() : (options.headers ?? {});
    const headers: Record<string, string> = { Accept: "application/json", ...extra };
    if (opts.body !== undefined) headers["Content-Type"] = "application/json";
    if (storage) {
      headers["X-Auth-Bearer"] = "1";
      const token = await storage.get();
      if (token) headers["Authorization"] = `Bearer ${token}`;
      const trusted = await storage.getTrustedDevice?.();
      if (trusted) headers["X-Auth-Trusted-Device"] = trusted;
    }

    let res: Response;
    try {
      res = await fetchImpl(url, {
        method,
        headers,
        body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
        credentials: mode === "cookie" ? "include" : "omit",
      });
    } catch (e) {
      return fail({
        code: "NETWORK_ERROR",
        message: e instanceof Error ? e.message : "Erreur réseau",
        status: 0,
      });
    }

    const text = await res.text();
    let json: unknown = null;
    if (text) {
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
    }

    if (!res.ok) {
      const e = json as { code?: string; message?: string } | null;
      return fail({
        code: (e?.code as AuthErrorCode | undefined) ?? "UNKNOWN_ERROR",
        message: e?.message ?? (res.statusText || "Erreur inconnue"),
        status: res.status,
      });
    }
    return { data: json as T, error: null };
  }

  // --- store de session -----------------------------------------------------
  let state: SessionState = { data: null, error: null, isPending: true };
  let loaded = false;
  let inflight: Promise<void> | null = null;
  const listeners = new Set<() => void>();

  const emit = (next: SessionState) => {
    state = next;
    for (const l of listeners) l();
  };

  const refresh = (): Promise<void> => {
    if (inflight) return inflight;
    inflight = (async () => {
      const res = await request<SessionData | null>("GET", "/get-session");
      loaded = true;
      if (res.error) emit({ data: state.data, error: res.error, isPending: false });
      else emit({ data: res.data, error: null, isPending: false });
    })().finally(() => {
      inflight = null;
    });
    return inflight;
  };

  const setSession = (data: SessionData | null) => {
    loaded = true;
    emit({ data, error: null, isPending: false });
  };

  // Mode bearer : jeton du challenge 2FA en cours (en mode cookie, il est dans un cookie HttpOnly).
  let pendingTwoFactor: string | null = null;

  // En mode bearer, mémorise le token reçu puis resynchronise la session.
  // Si la 2FA est requise, aucune session n'existe encore : on attend twoFactor.verify.
  async function afterSignIn<T extends SignInResponse>(res: Result<T>): Promise<Result<T>> {
    if (res.error) return res;
    const d: SignInResponse = res.data;
    if ("twoFactorRequired" in d) {
      if (d.twoFactorToken) pendingTwoFactor = d.twoFactorToken;
      return res;
    }
    pendingTwoFactor = null;
    if (storage && d.token) await storage.set(d.token);
    if (storage && d.trustedDeviceToken) await storage.setTrustedDevice?.(d.trustedDeviceToken);
    await refresh();
    return res;
  }

  // OAuth : le serveur renvoie l'URL du fournisseur, on y redirige le navigateur.
  // Le cookie qui lie le flux au navigateur est posé par cette réponse : mode cookie obligatoire.
  async function startOAuth(path: string, input: OAuthInput): Promise<Result<{ url: string }>> {
    if (mode !== "cookie") {
      return fail({ code: "UNKNOWN_ERROR", message: "OAuth exige le mode \"cookie\"", status: 0 });
    }
    const { redirect = true, ...rest } = input;
    const body = {
      ...rest,
      callbackURL: rest.callbackURL ?? (typeof window !== "undefined" ? window.location.href : undefined),
    };
    const res = await request<{ url: string }>("POST", path, { body });
    if (!res.error && redirect && typeof window !== "undefined") window.location.assign(res.data.url);
    return res;
  }

  // Connexion par passkey : begin -> navigator.credentials.get -> finish.
  async function signInWithPasskey(): Promise<Result<AuthResponse>> {
    if (!passkeysSupported()) {
      return fail({ code: "PASSKEY_UNSUPPORTED", message: "Les passkeys ne sont pas supportées ici", status: 0 });
    }
    const begin = await request<{ challengeId: string; options: { publicKey: Record<string, any> } }>(
      "POST",
      "/passkey/login/begin",
      { body: {} },
    );
    if (begin.error) return fail(begin.error);

    const pk = begin.data.options.publicKey;
    let cred: PublicKeyCredential | null;
    try {
      cred = (await navigator.credentials.get({
        publicKey: {
          ...pk,
          challenge: b64urlToBuffer(pk.challenge),
          allowCredentials: decodeDescriptors(pk.allowCredentials),
        } as PublicKeyCredentialRequestOptions,
      })) as PublicKeyCredential | null;
    } catch (e) {
      return webAuthnFailure(e);
    }
    if (!cred) return fail({ code: "PASSKEY_CANCELLED", message: "Opération annulée", status: 0 });

    const r = cred.response as AuthenticatorAssertionResponse;
    const res = await request<AuthResponse>("POST", "/passkey/login/finish", {
      body: {
        challengeId: begin.data.challengeId,
        credential: {
          id: cred.id,
          rawId: bufferToB64url(cred.rawId),
          type: cred.type,
          authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
          clientExtensionResults: cred.getClientExtensionResults(),
          response: {
            clientDataJSON: bufferToB64url(r.clientDataJSON),
            authenticatorData: bufferToB64url(r.authenticatorData),
            signature: bufferToB64url(r.signature),
            userHandle: bufferToB64url(r.userHandle),
          },
        },
      },
    });
    return afterSignIn(res);
  }

  // Enregistrement d'une passkey : begin -> navigator.credentials.create -> finish.
  async function registerPasskey(input: { name?: string; password?: string } = {}): Promise<Result<{ passkey: Passkey }>> {
    if (!passkeysSupported()) {
      return fail({ code: "PASSKEY_UNSUPPORTED", message: "Les passkeys ne sont pas supportées ici", status: 0 });
    }
    const begin = await request<{ challengeId: string; options: { publicKey: Record<string, any> } }>(
      "POST",
      "/passkey/register/begin",
      { body: input },
    );
    if (begin.error) return fail(begin.error);

    const pk = begin.data.options.publicKey;
    let cred: PublicKeyCredential | null;
    try {
      cred = (await navigator.credentials.create({
        publicKey: {
          ...pk,
          challenge: b64urlToBuffer(pk.challenge),
          user: { ...pk.user, id: b64urlToBuffer(pk.user.id) },
          excludeCredentials: decodeDescriptors(pk.excludeCredentials),
        } as PublicKeyCredentialCreationOptions,
      })) as PublicKeyCredential | null;
    } catch (e) {
      return webAuthnFailure(e);
    }
    if (!cred) return fail({ code: "PASSKEY_CANCELLED", message: "Opération annulée", status: 0 });

    const r = cred.response as AuthenticatorAttestationResponse;
    return request<{ passkey: Passkey }>("POST", "/passkey/register/finish", {
      body: {
        challengeId: begin.data.challengeId,
        credential: {
          id: cred.id,
          rawId: bufferToB64url(cred.rawId),
          type: cred.type,
          authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
          clientExtensionResults: cred.getClientExtensionResults(),
          response: {
            clientDataJSON: bufferToB64url(r.clientDataJSON),
            attestationObject: bufferToB64url(r.attestationObject),
            transports: r.getTransports?.() ?? [],
          },
        },
      },
    });
  }

  // Après une action réussie, on relit la session (ex. updateUser, changePassword).
  async function thenRefresh<T>(res: Result<T>): Promise<Result<T>> {
    if (!res.error) await refresh();
    return res;
  }

  return {
    signUp: {
      email: async (input) => afterSignIn(await request<AuthResponse>("POST", "/sign-up/email", { body: input })),
    },
    signIn: {
      email: async (input) => afterSignIn(await request<AuthResponse>("POST", "/sign-in/email", { body: input })),
      oauth: (input) => startOAuth("/sign-in/oauth", input),
      idToken: async (input) =>
        afterSignIn(await request<SignInResponse>("POST", "/sign-in/oauth/id-token", { body: input })),
      passkey: () => signInWithPasskey(),
      magicLink: (input) => request<StatusResponse>("POST", "/sign-in/magic-link", { body: input }),
      phone: {
        sendCode: (input) => request<StatusResponse>("POST", "/sign-in/phone/send-code", { body: input }),
        verify: async (input) =>
          afterSignIn(await request<SignInResponse>("POST", "/sign-in/phone/verify", { body: input })),
      },
    },
    magicLink: {
      verify: async (input) =>
        afterSignIn(await request<SignInResponse>("POST", "/magic-link/verify", { body: input })),
    },
    changeEmail: (input) => request<StatusResponse>("POST", "/change-email", { body: input }),
    confirmEmailChange: async (input) =>
      thenRefresh(await request<{ user: User }>("POST", "/change-email/confirm", { body: input })),
    deleteAccount: async (input) => {
      const res = await request<DeleteAccountResponse>("POST", "/delete-account", { body: input ?? {} });
      if (!res.error && res.data.deleted) {
        if (storage) await storage.remove();
        setSession(null);
      }
      return res;
    },
    confirmDeleteAccount: async (input) =>
      thenRefresh(await request<DeleteAccountResponse>("POST", "/delete-account/confirm", { body: input })),
    exportData: (input) => request<UserExport>("POST", "/export-data", { body: input ?? {} }),
    passkey: {
      register: (input) => registerPasskey(input),
      list: () => request<Passkey[]>("GET", "/passkey/list"),
      rename: (input) => request<StatusResponse>("POST", "/passkey/rename", { body: input }),
      delete: (input) => request<StatusResponse>("POST", "/passkey/delete", { body: input }),
    },
    linkIdToken: (input) => request<StatusResponse>("POST", "/link-oauth/id-token", { body: input }),
    twoFactor: {
      enable: (input) => request<TwoFactorSetup>("POST", "/two-factor/enable", { body: input ?? {} }),
      confirm: async (input) =>
        thenRefresh(await request<StatusResponse>("POST", "/two-factor/confirm", { body: input })),
      disable: async (input) =>
        thenRefresh(await request<StatusResponse>("POST", "/two-factor/disable", { body: input ?? {} })),
      sendOtp: (input) =>
        request<{ status: boolean; sentTo?: string }>("POST", "/two-factor/send-otp", {
          body: { channel: input?.channel, twoFactorToken: pendingTwoFactor ?? undefined },
        }),
      regenerateBackupCodes: (input) =>
        request<{ backupCodes: string[] }>("POST", "/two-factor/regenerate-backup-codes", { body: input ?? {} }),
      verify: async (input) =>
        afterSignIn(
          await request<AuthResponse>("POST", "/two-factor/verify", {
            body: { ...input, twoFactorToken: pendingTwoFactor ?? undefined },
          }),
        ),
    },
    linkOAuth: (input) => startOAuth("/link-oauth", input),
    listAccounts: () => request<Account[]>("GET", "/list-accounts"),
    unlinkAccount: (input) => request<{ status: boolean; revoked: boolean }>("POST", "/unlink-account", { body: input }),
    phone: {
      sendCode: (input) => request<StatusResponse>("POST", "/phone/send-code", { body: input }),
      verify: async (input) => thenRefresh(await request<StatusResponse>("POST", "/phone/verify", { body: input })),
      remove: async (input) =>
        thenRefresh(await request<StatusResponse>("POST", "/phone/remove", { body: input ?? {} })),
    },
    async signOut() {
      const res = await request<StatusResponse>("POST", "/sign-out");
      if (!res.error) {
        if (storage) await storage.remove();
        setSession(null);
      }
      return res;
    },
    async getSession() {
      const res = await request<SessionData | null>("GET", "/get-session");
      if (!res.error) setSession(res.data);
      return res;
    },
    listSessions: () => request<Session[]>("GET", "/list-sessions"),
    revokeSession: async (input) =>
      thenRefresh(await request<StatusResponse>("POST", "/revoke-session", { body: input })),
    revokeOtherSessions: () => request<StatusResponse>("POST", "/revoke-other-sessions"),
    changePassword: (input) => request<StatusResponse>("POST", "/change-password", { body: input }),
    updateUser: async (input) => thenRefresh(await request<{ user: User }>("POST", "/update-user", { body: input })),
    requestPasswordReset: (input) => request<StatusResponse>("POST", "/request-password-reset", { body: input }),
    resetPassword: (input) => request<StatusResponse>("POST", "/reset-password", { body: input }),
    sendVerificationEmail: (input) => request<StatusResponse>("POST", "/send-verification-email", { body: input }),
    verifyEmail: (input) => request<StatusResponse>("GET", "/verify-email", { query: { token: input.token } }),
    session: {
      get: () => state,
      subscribe: (listener) => {
        listeners.add(listener);
        return () => {
          listeners.delete(listener);
        };
      },
      refresh,
      ensureLoaded: () => {
        if (!loaded) void refresh();
      },
    },
  };
}
