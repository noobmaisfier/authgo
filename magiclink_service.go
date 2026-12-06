package authgo

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// magicLinkSend envoie un lien de connexion. Réponse identique que l'adresse soit connue ou non (pas
// d'énumération) ; un email inconnu ne reçoit rien sauf si AutoSignUp.
func (a *Auth) magicLinkSend(ctx context.Context, req magicLinkSendRequest) error {
	send := a.cfg.MagicLink.Send
	if send == nil {
		return ErrMagicLinkUnavailable
	}
	email, err := normalizeEmail(req.Email)
	if err != nil {
		return err
	}
	callback, err := a.checkCallbackURL(req.CallbackURL)
	if err != nil {
		return err
	}
	name := strings.TrimSpace(req.Name)
	if utf8.RuneCountInString(name) > 100 {
		return ErrInvalidName
	}

	_, err = a.dbUserByEmail(ctx, email)
	exists := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if !exists && !a.cfg.MagicLink.AutoSignUp {
		return nil
	}
	// Délai minimal entre deux envois à la même adresse : évite d'inonder une boîte mail (et de brûler du quota).
	recent, err := a.dbMagicLinkRecent(ctx, email, a.cfg.MagicLink.Cooldown)
	if err != nil {
		return err
	}
	if recent {
		return nil
	}

	raw, hash := newToken()
	exp := a.cfg.MagicLink.ExpiresIn
	if err := a.dbReplaceMagicLink(ctx, email, hash, strPtr(name), time.Now().Add(exp)); err != nil {
		return err
	}
	link := a.frontLink(callback, "/magic-link", raw)
	a.async("envoi du lien magique", func(ctx context.Context) error {
		return send(ctx, MagicLinkPayload{Email: email, URL: link, Token: raw, ExpiresIn: exp, NewUser: !exists})
	})
	return nil
}

// magicLinkVerify consomme le lien et renvoie l'utilisateur (créé si AutoSignUp et inconnu).
func (a *Auth) magicLinkVerify(ctx context.Context, token string) (user User, isNew bool, err error) {
	if a.cfg.MagicLink.Send == nil { // fonction coupée : les liens déjà envoyés ne servent plus
		return User{}, false, ErrMagicLinkUnavailable
	}
	if token == "" {
		return User{}, false, ErrInvalidToken
	}
	email, name, err := a.dbConsumeMagicLink(ctx, hashToken(token))
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, false, ErrInvalidToken
	}
	if err != nil {
		return User{}, false, err
	}

	user, err = a.dbUserByEmail(ctx, email)
	if err == nil {
		// Le clic prouve que l'email est à celui qui le reçoit. Si le compte n'avait jamais vérifié son email, il a pu
		// être créé par un tiers (squat) : on retire son mot de passe, ses sessions et ses jetons avant d'y connecter.
		if !user.EmailVerified {
			if err := a.dbNeutralizeUnverified(ctx, user.ID); err != nil {
				return User{}, false, err
			}
			user.EmailVerified = true
		}
		return user, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return User{}, false, err
	}
	if !a.cfg.MagicLink.AutoSignUp {
		return User{}, false, ErrInvalidToken
	}

	display := strings.TrimSpace(deref(name))
	if display == "" {
		display = email[:strings.Index(email, "@")]
	}
	display = truncateRunes(display, 100)
	if err := a.beforeUserCreate(ctx, UserDraft{Email: email, Name: display, Method: "magic-link"}); err != nil {
		return User{}, false, err
	}
	user, err = a.dbInsertVerifiedEmailUser(ctx, randomID(), display, email)
	if isUniqueViolation(err) { // créé entre-temps (autre clic, autre méthode) : on s'y connecte
		user, err = a.dbUserByEmail(ctx, email)
		return user, false, err
	}
	if err != nil {
		return User{}, false, err
	}
	if h := a.cfg.Hooks.OnUserCreated; h != nil {
		if err := h(ctx, user); err != nil {
			a.log.Error("authgo: hook OnUserCreated", "user", user.ID, "err", err)
		}
	}
	return user, true, nil
}
