export interface User {
  id: string;
  name: string;
  /** null pour un compte créé par téléphone, tant qu'aucun email n'a été ajouté (`client.changeEmail`). */
  email: string | null;
  emailVerified: boolean;
  image: string | null;
  createdAt: string;
  updatedAt: string;
  twoFactorEnabled: boolean;
  /** Numéro vérifié (E.164, ex. "+221771234567"), ou null. Voir `client.phone`. */
  phoneNumber: string | null;
}

export interface Session {
  id: string;
  userId: string;
  expiresAt: string;
  ipAddress: string | null;
  userAgent: string | null;
  createdAt: string;
  updatedAt: string;
  /** Présent (true) uniquement dans listSessions, sur la session courante. */
  current?: boolean;
}

/** Méthode de connexion d'un compte ("credential" = email + mot de passe, ou "google", "github"...). */
export interface Account {
  id: string;
  providerId: string;
  createdAt: string;
}

/** Une passkey enregistrée (Face ID, Touch ID, Windows Hello, clé de sécurité). */
export interface Passkey {
  id: string;
  name: string;
  createdAt: string;
  lastUsedAt: string | null;
  /** "multiDevice" : synchronisée (iCloud, Google...) ; "singleDevice" : liée à l'appareil. */
  deviceType: "multiDevice" | "singleDevice";
  backedUp: boolean;
}

export interface SessionData {
  session: Session;
  user: User;
}

/** Codes renvoyés par le serveur (stables, à utiliser pour l'i18n) + codes côté client. */
export type AuthErrorCode =
  | "INVALID_BODY"
  | "INVALID_EMAIL"
  | "INVALID_NAME"
  | "INVALID_IMAGE"
  | "PASSWORD_TOO_SHORT"
  | "PASSWORD_TOO_LONG"
  | "INVALID_PASSWORD"
  | "INVALID_EMAIL_OR_PASSWORD"
  | "UNAUTHORIZED"
  | "USER_ALREADY_EXISTS"
  | "EMAIL_NOT_VERIFIED"
  | "INVALID_TOKEN"
  | "INVALID_ORIGIN"
  | "INVALID_REDIRECT"
  | "SESSION_NOT_FOUND"
  | "TOO_MANY_REQUESTS"
  | "EMAIL_NOT_CONFIGURED"
  | "OAUTH_PROVIDER_NOT_FOUND"
  | "INVALID_STATE"
  | "OAUTH_ACCESS_DENIED"
  | "OAUTH_EXCHANGE_FAILED"
  | "OAUTH_PROFILE_FAILED"
  | "OAUTH_EMAIL_REQUIRED"
  | "ACCOUNT_NOT_LINKED"
  | "ACCOUNT_ALREADY_LINKED"
  | "ACCOUNT_NOT_UNLINKABLE"
  | "INVALID_ID_TOKEN"
  | "OAUTH_FLOW_UNSUPPORTED"
  | "TWO_FACTOR_UNAVAILABLE"
  | "TWO_FACTOR_ALREADY_ENABLED"
  | "TWO_FACTOR_NOT_SET_UP"
  | "INVALID_TWO_FACTOR_CODE"
  | "TWO_FACTOR_CHALLENGE_EXPIRED"
  | "PASSKEY_UNAVAILABLE"
  | "INVALID_PASSKEY_RESPONSE"
  | "PASSKEY_CHALLENGE_EXPIRED"
  | "PASSKEY_NOT_RECOGNIZED"
  | "PASSKEY_CLONE_DETECTED"
  | "PASSKEY_NOT_FOUND"
  | "PASSKEY_NOT_DELETABLE"
  | "PASSKEY_CANCELLED"
  | "PASSKEY_UNSUPPORTED"
  | "TWO_FACTOR_OTP_UNAVAILABLE"
  | "USER_CREATION_REJECTED"
  | "OAUTH_TOKEN_UNAVAILABLE"
  | "SMS_UNAVAILABLE"
  | "SMS_RATE_LIMITED"
  | "EMAIL_PASSWORD_UNAVAILABLE"
  | "INVALID_PHONE"
  | "INVALID_PHONE_CODE"
  | "PHONE_IN_USE"
  | "PHONE_NOT_SET"
  | "SAME_EMAIL"
  | "SESSION_NOT_FRESH"
  | "USER_DELETION_REJECTED"
  | "MAGIC_LINK_UNAVAILABLE"
  | "PHONE_LOGIN_UNAVAILABLE"
  | "INVALID_CHANNEL"
  | "EMAIL_NOT_SET"
  | "LAST_LOGIN_METHOD"
  | "NOT_FOUND"
  | "INTERNAL_ERROR"
  | "NETWORK_ERROR"
  | "UNKNOWN_ERROR";

export interface AuthError {
  code: AuthErrorCode;
  message: string;
  /** Statut HTTP (0 en cas d'erreur réseau). */
  status: number;
}

export type Result<T> =
  | { data: T; error: null }
  | { data: null; error: AuthError };

export interface AuthResponse {
  user: User;
  /** Non nul uniquement en mode "bearer". */
  token: string | null;
  verificationRequired: boolean;
  /** Connexion par ID token : le compte vient d'être créé. */
  isNewUser?: boolean;
  /** Mode bearer, après verify({ trustDevice: true }) : le client le mémorise tout seul. */
  trustedDeviceToken?: string;
}

/**
 * Le compte a la 2FA : aucune session n'est ouverte. Demande le code à l'utilisateur puis appelle
 * `client.twoFactor.verify({ code })`. (`twoFactorToken` n'existe qu'en mode bearer ; le client le
 * mémorise tout seul.)
 */
export interface TwoFactorRequired {
  twoFactorRequired: true;
  twoFactorToken?: string;
}

export type SignInResponse = AuthResponse | TwoFactorRequired;

export interface TwoFactorSetup {
  /** À afficher en QR code (otpauth://...). */
  totpURI: string;
  /** Pour la saisie manuelle. */
  secret: string;
  /** À montrer une seule fois : le serveur ne les conserve que hashés. */
  backupCodes: string[];
}

export interface StatusResponse {
  status: boolean;
}

export interface SessionState {
  data: SessionData | null;
  error: AuthError | null;
  /** true tant que la première lecture de session n'est pas terminée. */
  isPending: boolean;
}

/** Résultat de deleteAccount / confirmDeleteAccount. */
export interface DeleteAccountResponse {
  status: boolean;
  /** Le compte est supprimé. */
  deleted: boolean;
  /** Un email de confirmation a été envoyé : le compte sera supprimé au clic (voir confirmDeleteAccount). */
  confirmationSent: boolean;
}

/** Tout ce qu'authgo conserve sur l'utilisateur, sans aucun secret ; `app` = données de ton produit. */
export interface UserExport {
  exportedAt: string;
  user: User;
  accounts: Account[];
  sessions: Session[];
  passkeys: Passkey[];
  twoFactor: { enabled: boolean; backupCodesRemaining: number; trustedDevices: number };
  messages: { purpose: string; sentAt: string }[];
  app?: Record<string, unknown>;
}

/** Canal d'envoi d'un code par téléphone (selon ce que le serveur autorise). */
export type PhoneChannel = "sms" | "whatsapp";
