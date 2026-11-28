package authgo

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// AppleWeb : « Sign in with Apple » avec redirection (flux web serveur).
//
//   - servicesID : l'identifiant « Services ID » (ex. com.monsaas.web), qui sert de client_id ;
//   - teamID, keyID : ton Team ID Apple et l'identifiant de la clé « Sign in with Apple » ;
//   - privateKeyPEM : le contenu du fichier .p8 de cette clé.
//
// Apple exige un secret client qui est un JWT ES256 signé par ta clé : authgo le génère à chaque échange.
// Apple renvoie l'utilisateur par un POST `form_post` cross-site : la config exige donc BaseURL en https
// (ou localhost), et le cookie de liaison du flux est posé en SameSite=None.
// Déclare chez Apple l'URL de retour {BaseURL}/api/auth/oauth/callback/apple.
// Pour accepter aussi la connexion native iOS : AppleWeb(...).WithAudiences(bundleID).
func AppleWeb(servicesID, teamID, keyID, privateKeyPEM string) OAuthProvider {
	key, keyErr := parseApplePrivateKey(privateKeyPEM)
	return OAuthProvider{
		ID:                 "apple",
		ClientID:           servicesID,
		Scopes:             []string{"name", "email"},
		AuthURL:            "https://appleid.apple.com/auth/authorize",
		TokenURL:           "https://appleid.apple.com/auth/token",
		ResponseMode:       "form_post",
		ProfileFromIDToken: true,
		RevokeURL:          "https://appleid.apple.com/auth/revoke",
		ClientSecretFunc: func() (string, error) {
			if keyErr != nil {
				return "", keyErr
			}
			return appleClientSecret(key, teamID, keyID, servicesID, time.Now())
		},
		IDToken: &IDTokenConfig{
			Issuers: []string{"https://appleid.apple.com"},
			JWKSURL: "https://appleid.apple.com/auth/keys",
		},
	}
}

func parseApplePrivateKey(pemStr string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("clé privée Apple : PEM illisible (colle le contenu du fichier .p8)")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("clé privée Apple : format PKCS#8 attendu")
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("clé privée Apple : clé ECDSA P-256 attendue")
	}
	return ec, nil
}

// appleClientSecret fabrique le secret client d'Apple : un JWT ES256 valable 5 minutes.
func appleClientSecret(key *ecdsa.PrivateKey, teamID, keyID, servicesID string, now time.Time) (string, error) {
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.RegisteredClaims{
		Issuer:    teamID,
		Subject:   servicesID,
		Audience:  jwt.ClaimStrings{"https://appleid.apple.com"},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
	})
	tok.Header["kid"] = keyID
	return tok.SignedString(key)
}
