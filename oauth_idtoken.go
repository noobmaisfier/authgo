package authgo

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// IDTokenConfig active la connexion native (mobile) : l'app obtient un ID token via le SDK
// Google/Apple et l'envoie à POST /sign-in/oauth/id-token. Signature RS256 vérifiée via JWKS.
type IDTokenConfig struct {
	Issuers []string // valeurs acceptées pour la claim "iss"
	JWKSURL string
	// Audiences : client IDs acceptés pour la claim "aud" en plus de OAuthProvider.ClientID
	// (ex. les client IDs iOS et Android de Google, le bundle ID d'Apple).
	Audiences []string
}

// WithAudiences renvoie une copie du fournisseur acceptant ces audiences supplémentaires.
func (p OAuthProvider) WithAudiences(ids ...string) OAuthProvider {
	if p.IDToken == nil {
		return p
	}
	cfg := *p.IDToken
	cfg.Audiences = append(append([]string{}, cfg.Audiences...), ids...)
	p.IDToken = &cfg
	return p
}

// Apple : connexion native uniquement (le flux web d'Apple exige un secret JWT signé, non géré).
// bundleIDs : l'identifiant de ton app iOS (et Services ID si besoin).
func Apple(bundleIDs ...string) OAuthProvider {
	return OAuthProvider{
		ID: "apple",
		IDToken: &IDTokenConfig{
			Issuers:   []string{"https://appleid.apple.com"},
			JWKSURL:   "https://appleid.apple.com/auth/keys",
			Audiences: bundleIDs,
		},
	}
}

// idClaims : claims standard (iss, aud, sub, exp, iat...) via jwt.RegisteredClaims + profil OpenID Connect.
type idClaims struct {
	jwt.RegisteredClaims
	Email         string   `json:"email"`
	EmailVerified flexBool `json:"email_verified"`
	Name          string   `json:"name"`
	Picture       string   `json:"picture"`
	Nonce         string   `json:"nonce"`
}

// verifyIDToken vérifie un ID token avec golang-jwt : signature RS256 uniquement (refuse "none", HS256...),
// expiration obligatoire, émission non future (marge 60 s), puis émetteur, audience, sub et, si fourni,
// le nonce (en clair, ou haché en SHA-256 hex comme le fait Apple).
func (a *Auth) verifyIDToken(ctx context.Context, p OAuthProvider, token, nonce string) (idClaims, error) {
	cfg := p.IDToken
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(60*time.Second),
	)
	var c idClaims
	_, err := parser.ParseWithClaims(token, &c, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return a.jwks.key(ctx, cfg.JWKSURL, kid)
	})
	if err != nil {
		return idClaims{}, err
	}

	if !containsString(cfg.Issuers, c.Issuer) {
		return idClaims{}, fmt.Errorf("émetteur %q refusé", c.Issuer)
	}
	if c.Subject == "" {
		return idClaims{}, errors.New("claim sub absente")
	}
	allowed := append([]string{p.ClientID}, cfg.Audiences...)
	audOK := false
	for _, got := range c.Audience {
		for _, want := range allowed {
			if want != "" && got == want {
				audOK = true
			}
		}
	}
	if !audOK {
		return idClaims{}, errors.New("audience refusée")
	}
	if nonce != "" {
		h := sha256.Sum256([]byte(nonce))
		if c.Nonce != nonce && c.Nonce != hex.EncodeToString(h[:]) {
			return idClaims{}, errors.New("nonce invalide")
		}
	}
	return c, nil
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// jwksCache met en cache les clés publiques des fournisseurs (1 h, rechargement au plus
// 1 fois par minute quand un kid est inconnu : rotation de clés).
type jwksCache struct {
	mu   sync.Mutex
	hc   *http.Client
	sets map[string]*jwkSet
}

type jwkSet struct {
	keys      map[string]*rsa.PublicKey
	fetchedAt time.Time
}

func newJWKSCache(hc *http.Client) *jwksCache {
	return &jwksCache{hc: hc, sets: map[string]*jwkSet{}}
}

func (c *jwksCache) key(ctx context.Context, url, kid string) (*rsa.PublicKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	set := c.sets[url]
	if set != nil && time.Since(set.fetchedAt) < time.Hour {
		if k, ok := set.keys[kid]; ok {
			return k, nil
		}
	}
	if set == nil || time.Since(set.fetchedAt) > time.Minute {
		fresh, err := c.fetch(ctx, url)
		if err != nil {
			if set != nil {
				if k, ok := set.keys[kid]; ok {
					return k, nil
				}
			}
			return nil, err
		}
		c.sets[url] = fresh
		set = fresh
	}
	if k, ok := set.keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("clé %q inconnue dans le JWKS", kid)
}

func (c *jwksCache) fetch(ctx context.Context, url string) (*jwkSet, error) {
	var body struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := getJSON(ctx, c.hc, url, "", &body); err != nil {
		return nil, err
	}
	set := &jwkSet{keys: map[string]*rsa.PublicKey{}, fetchedAt: time.Now()}
	for _, k := range body.Keys {
		if k.Kty != "RSA" {
			continue
		}
		nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
		eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			continue
		}
		e := new(big.Int).SetBytes(eb).Int64()
		if e <= 0 {
			continue
		}
		set.keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(e)}
	}
	if len(set.keys) == 0 {
		return nil, errors.New("JWKS sans clé RSA exploitable")
	}
	return set, nil
}
