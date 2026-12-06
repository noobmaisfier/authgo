package authgo

import (
	"context"
	"strconv"
)

// RotationCount : bilan pour une famille de secrets.
type RotationCount struct {
	Rotated        int // ré-chiffrés pendant cet appel
	AlreadyCurrent int // déjà chiffrés avec la clé courante
	Unreadable     int // illisibles avec les clés configurées : il manque une ancienne clé, rien n'a été modifié
	Skipped        int // modifiés en parallèle pendant l'appel : relance pour les traiter
}

// RotationReport : résultat de RotateEncryptionKeys.
type RotationReport struct {
	TwoFactor   RotationCount // secrets TOTP
	OAuthTokens RotationCount // tokens des fournisseurs (OAuth.StoreTokens)
}

// Done : plus rien ne dépend d'une ancienne clé (tu peux la retirer de la config).
func (r RotationReport) Done() bool {
	return r.TwoFactor.Rotated+r.TwoFactor.Unreadable+r.TwoFactor.Skipped+
		r.OAuthTokens.Rotated+r.OAuthTokens.Unreadable+r.OAuthTokens.Skipped == 0
}

const rotationPage = 200

// RotateEncryptionKeys ré-chiffre avec la clé courante tous les secrets chiffrés avec une ancienne clé (ou avec
// l'ancien format sans identifiant de clé). Idempotent et reprenable : tu peux le relancer, l'interrompre, ou le
// lancer pendant que le service tourne (traitement par pages, aucune ligne verrouillée longtemps, et une ligne
// modifiée entre-temps n'est jamais écrasée : elle est comptée dans Skipped).
//
// Procédure : mets la nouvelle clé en clé courante et l'ancienne dans Previous...Keys, déploie, appelle
// RotateEncryptionKeys, puis retire l'ancienne clé quand le rapport est Done() (une 2e passe sans rien à faire).
func (a *Auth) RotateEncryptionKeys(ctx context.Context) (RotationReport, error) {
	var rep RotationReport
	var err error
	if a.twoFactorKeys != nil {
		if rep.TwoFactor, err = a.rotateTwoFactor(ctx); err != nil {
			return rep, err
		}
	}
	if a.tokenKeys != nil {
		if rep.OAuthTokens, err = a.rotateTokens(ctx); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

func (a *Auth) rotateTwoFactor(ctx context.Context) (RotationCount, error) {
	var c RotationCount
	var after UserID
	for {
		page, err := a.dbTwoFactorSecretsPage(ctx, after, rotationPage)
		if err != nil {
			return c, err
		}
		if len(page) == 0 {
			return c, nil
		}
		for _, r := range page {
			after = r.UserID
			aad := strconv.FormatInt(r.UserID.Int64(), 10)
			plain, current, err := a.twoFactorKeys.decrypt(aad, r.Enc)
			switch {
			case err != nil:
				c.Unreadable++
				a.log.Warn("authgo: secret 2FA illisible pendant la rotation", "user", r.UserID)
				continue
			case current:
				c.AlreadyCurrent++
				continue
			}
			enc, err := a.twoFactorKeys.encrypt(aad, plain)
			if err != nil {
				return c, err
			}
			ok, err := a.dbReplaceTwoFactorSecret(ctx, r.UserID, r.Enc, enc)
			if err != nil {
				return c, err
			}
			if ok {
				c.Rotated++
			} else {
				c.Skipped++
			}
		}
	}
}

func (a *Auth) rotateTokens(ctx context.Context) (RotationCount, error) {
	var c RotationCount
	var after AccountID
	for {
		page, err := a.dbTokenSecretsPage(ctx, after, rotationPage)
		if err != nil {
			return c, err
		}
		if len(page) == 0 {
			return c, nil
		}
		for _, r := range page {
			after = r.ID
			aad := tokenAAD(r.ProviderID, r.AccountID)
			reencrypt := func(enc *string) (out *string, current, ok bool, err error) {
				if enc == nil {
					return nil, true, true, nil
				}
				plain, cur, derr := a.tokenKeys.decrypt(aad, *enc)
				if derr != nil {
					return nil, false, false, nil
				}
				if cur {
					return enc, true, true, nil
				}
				n, eerr := a.tokenKeys.encrypt(aad, plain)
				if eerr != nil {
					return nil, false, false, eerr
				}
				return &n, false, true, nil
			}
			access, accCur, accOK, err := reencrypt(r.Access.Ptr())
			if err != nil {
				return c, err
			}
			refresh, refCur, refOK, err := reencrypt(r.Refresh.Ptr())
			if err != nil {
				return c, err
			}
			switch {
			case !accOK || !refOK:
				c.Unreadable++
				a.log.Warn("authgo: token OAuth illisible pendant la rotation", "provider", r.ProviderID)
			case accCur && refCur:
				c.AlreadyCurrent++
			default:
				ok, err := a.dbReplaceTokenSecrets(ctx, r, access, refresh)
				if err != nil {
					return c, err
				}
				if ok {
					c.Rotated++
				} else {
					c.Skipped++
				}
			}
		}
	}
}
