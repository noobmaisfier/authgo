package authgo

import (
	"fmt"
	"net/http"
)

// Error est l'erreur standard renvoyée par l'API : {"code": "...", "message": "..."}.
// Les codes sont stables (le client TypeScript les expose) : utilise-les pour l'i18n.
type Error struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func newError(status int, code, msg string) *Error {
	return &Error{Status: status, Code: code, Message: msg}
}

var (
	ErrInvalidBody               = newError(http.StatusBadRequest, "INVALID_BODY", "Corps de requête invalide")
	ErrInvalidEmail              = newError(http.StatusBadRequest, "INVALID_EMAIL", "Adresse email invalide")
	ErrInvalidName               = newError(http.StatusBadRequest, "INVALID_NAME", "Nom invalide (1 à 100 caractères)")
	ErrInvalidImage              = newError(http.StatusBadRequest, "INVALID_IMAGE", "URL d'image invalide")
	ErrPasswordTooLong           = newError(http.StatusBadRequest, "PASSWORD_TOO_LONG", "Mot de passe trop long")
	ErrInvalidPassword           = newError(http.StatusBadRequest, "INVALID_PASSWORD", "Mot de passe incorrect")
	ErrInvalidCredentials        = newError(http.StatusUnauthorized, "INVALID_EMAIL_OR_PASSWORD", "Email ou mot de passe incorrect")
	ErrUnauthorized              = newError(http.StatusUnauthorized, "UNAUTHORIZED", "Non authentifié")
	ErrUserAlreadyExists         = newError(http.StatusUnprocessableEntity, "USER_ALREADY_EXISTS", "Un compte existe déjà avec cet email")
	ErrEmailNotVerified          = newError(http.StatusForbidden, "EMAIL_NOT_VERIFIED", "Email non vérifié")
	ErrInvalidToken              = newError(http.StatusBadRequest, "INVALID_TOKEN", "Lien invalide ou expiré")
	ErrInvalidOrigin             = newError(http.StatusForbidden, "INVALID_ORIGIN", "Origine non autorisée")
	ErrInvalidRedirect           = newError(http.StatusBadRequest, "INVALID_REDIRECT", "URL de redirection non autorisée")
	ErrSessionNotFound           = newError(http.StatusNotFound, "SESSION_NOT_FOUND", "Session introuvable")
	ErrTooManyRequests           = newError(http.StatusTooManyRequests, "TOO_MANY_REQUESTS", "Trop de tentatives, réessaie plus tard")
	ErrEmailNotConfigured        = newError(http.StatusNotImplemented, "EMAIL_NOT_CONFIGURED", "L'envoi d'emails n'est pas configuré")
	ErrOAuthProviderNotFound     = newError(http.StatusNotFound, "OAUTH_PROVIDER_NOT_FOUND", "Fournisseur OAuth inconnu")
	ErrInvalidState              = newError(http.StatusBadRequest, "INVALID_STATE", "Session OAuth invalide ou expirée, réessaie")
	ErrOAuthAccessDenied         = newError(http.StatusBadRequest, "OAUTH_ACCESS_DENIED", "Connexion refusée par le fournisseur")
	ErrOAuthExchangeFailed       = newError(http.StatusBadGateway, "OAUTH_EXCHANGE_FAILED", "Échec de l'échange avec le fournisseur OAuth")
	ErrOAuthProfileFailed        = newError(http.StatusBadGateway, "OAUTH_PROFILE_FAILED", "Impossible de lire le profil du fournisseur")
	ErrOAuthEmailRequired        = newError(http.StatusBadRequest, "OAUTH_EMAIL_REQUIRED", "Le fournisseur n'a pas communiqué d'email")
	ErrAccountNotLinked          = newError(http.StatusForbidden, "ACCOUNT_NOT_LINKED", "Un compte existe avec cet email : connecte-toi d'abord, puis lie ce fournisseur")
	ErrAccountAlreadyLinked      = newError(http.StatusConflict, "ACCOUNT_ALREADY_LINKED", "Ce compte est déjà lié à un autre utilisateur")
	ErrAccountNotUnlinkable      = newError(http.StatusBadRequest, "ACCOUNT_NOT_UNLINKABLE", "Compte introuvable, ou c'est ta dernière méthode de connexion")
	ErrInvalidIDToken            = newError(http.StatusUnauthorized, "INVALID_ID_TOKEN", "ID token invalide ou expiré")
	ErrOAuthFlowUnsupported      = newError(http.StatusBadRequest, "OAUTH_FLOW_UNSUPPORTED", "Ce fournisseur ne supporte pas ce type de connexion")
	ErrTwoFactorUnavailable      = newError(http.StatusServiceUnavailable, "TWO_FACTOR_UNAVAILABLE", "La double authentification n'est pas disponible")
	ErrTwoFactorAlreadyEnabled   = newError(http.StatusBadRequest, "TWO_FACTOR_ALREADY_ENABLED", "La double authentification est déjà activée")
	ErrTwoFactorNotSetUp         = newError(http.StatusBadRequest, "TWO_FACTOR_NOT_SET_UP", "La double authentification n'est pas configurée")
	ErrInvalidTwoFactorCode      = newError(http.StatusUnauthorized, "INVALID_TWO_FACTOR_CODE", "Code de vérification incorrect")
	ErrTwoFactorChallengeExpired = newError(http.StatusUnauthorized, "TWO_FACTOR_CHALLENGE_EXPIRED", "Vérification expirée ou trop d'essais, reconnecte-toi")
	ErrPasskeyUnavailable        = newError(http.StatusServiceUnavailable, "PASSKEY_UNAVAILABLE", "Les passkeys ne sont pas activées")
	ErrInvalidPasskeyResponse    = newError(http.StatusBadRequest, "INVALID_PASSKEY_RESPONSE", "Réponse de la passkey invalide")
	ErrPasskeyChallengeExpired   = newError(http.StatusBadRequest, "PASSKEY_CHALLENGE_EXPIRED", "Demande expirée, recommence")
	ErrPasskeyNotRecognized      = newError(http.StatusUnauthorized, "PASSKEY_NOT_RECOGNIZED", "Passkey non reconnue")
	ErrPasskeyCloneDetected      = newError(http.StatusUnauthorized, "PASSKEY_CLONE_DETECTED", "Cette passkey semble avoir été clonée : connexion refusée")
	ErrPasskeyNotFound           = newError(http.StatusNotFound, "PASSKEY_NOT_FOUND", "Passkey introuvable")
	ErrPasskeyNotDeletable       = newError(http.StatusBadRequest, "PASSKEY_NOT_DELETABLE", "Passkey introuvable, ou c'est ta dernière méthode de connexion")
	ErrUserCreationRejected      = newError(http.StatusForbidden, "USER_CREATION_REJECTED", "La création de compte est refusée")
	ErrOTPUnavailable            = newError(http.StatusServiceUnavailable, "TWO_FACTOR_OTP_UNAVAILABLE", "Le code par email n'est pas activé")
	ErrOAuthTokenUnavailable     = newError(http.StatusBadRequest, "OAUTH_TOKEN_UNAVAILABLE", "Aucun token valide pour ce fournisseur : l'utilisateur doit se reconnecter")
	ErrSMSUnavailable            = newError(http.StatusServiceUnavailable, "SMS_UNAVAILABLE", "L'envoi de SMS n'est pas activé")
	ErrSMSRateLimited            = newError(http.StatusTooManyRequests, "SMS_RATE_LIMITED", "Trop de SMS envoyés, réessaie plus tard")
	ErrEmailPasswordUnavailable  = newError(http.StatusServiceUnavailable, "EMAIL_PASSWORD_UNAVAILABLE", "La connexion par email et mot de passe n'est pas activée")
	ErrInvalidPhone              = newError(http.StatusBadRequest, "INVALID_PHONE", "Numéro invalide : utilise le format international, ex. +221771234567")
	ErrInvalidPhoneCode          = newError(http.StatusBadRequest, "INVALID_PHONE_CODE", "Code incorrect, expiré ou trop d'essais")
	ErrPhoneInUse                = newError(http.StatusConflict, "PHONE_IN_USE", "Ce numéro est déjà utilisé par un autre compte")
	ErrPhoneNotSet               = newError(http.StatusBadRequest, "PHONE_NOT_SET", "Aucun numéro vérifié sur ce compte")
	ErrEmailNotSet               = newError(http.StatusBadRequest, "EMAIL_NOT_SET", "Aucun email sur ce compte")
	ErrSameEmail                 = newError(http.StatusBadRequest, "SAME_EMAIL", "C'est déjà l'email de ce compte")
	ErrSessionNotFresh           = newError(http.StatusForbidden, "SESSION_NOT_FRESH", "Reconnecte-toi pour confirmer cette action")
	ErrUserDeletionRejected      = newError(http.StatusForbidden, "USER_DELETION_REJECTED", "La suppression du compte est refusée")
	ErrMagicLinkUnavailable      = newError(http.StatusServiceUnavailable, "MAGIC_LINK_UNAVAILABLE", "La connexion par lien magique n'est pas activée")
	ErrPhoneLoginUnavailable     = newError(http.StatusServiceUnavailable, "PHONE_LOGIN_UNAVAILABLE", "La connexion par téléphone n'est pas activée")
	ErrInvalidChannel            = newError(http.StatusBadRequest, "INVALID_CHANNEL", "Canal d'envoi non autorisé")
	ErrLastLoginMethod           = newError(http.StatusBadRequest, "LAST_LOGIN_METHOD", "C'est ta dernière méthode de connexion : ajoute-en une autre d'abord")
	ErrNotFound                  = newError(http.StatusNotFound, "NOT_FOUND", "Route introuvable")
	ErrInternal                  = newError(http.StatusInternalServerError, "INTERNAL_ERROR", "Erreur interne")
)

func newPasswordTooShort(min int) *Error {
	return newError(http.StatusBadRequest, "PASSWORD_TOO_SHORT",
		fmt.Sprintf("Le mot de passe doit contenir au moins %d caractères", min))
}

// NewError permet à tes hooks de renvoyer une erreur standardisée {code, message} avec le statut HTTP voulu.
func NewError(status int, code, message string) *Error { return newError(status, code, message) }
