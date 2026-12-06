package authgo

import (
	"strings"
	"time"
	"unicode/utf8"
)

type User struct {
	ID   UserID `json:"id"`
	Name string `json:"name"`
	// Email : nil pour un compte créé par téléphone (voir PhoneLogin) tant qu'aucun email n'a été ajouté.
	Email         *string   `json:"email"`
	EmailVerified bool      `json:"emailVerified"`
	Image         *string   `json:"image"`
	CreatedAt     time.Time `json:"createdAt"`
	UpdatedAt     time.Time `json:"updatedAt"`
	// TwoFactorEnabled : la 2FA TOTP est active (voir TwoFactorConfig).
	TwoFactorEnabled bool `json:"twoFactorEnabled"`
	// PhoneNumber : numéro vérifié (E.164), nil sinon. Voir les routes /phone/*.
	PhoneNumber *string `json:"phoneNumber"`
}

type userResponse struct {
	User User `json:"user"`
}

// updateUserRequest : champs absents = inchangés ; image "" = supprimer l'image.
type updateUserRequest struct {
	Name  *string `json:"name"`
	Image *string `json:"image"`
}

func (r *updateUserRequest) validate() error {
	if r.Name != nil {
		n := strings.TrimSpace(*r.Name)
		if n == "" || utf8.RuneCountInString(n) > 100 {
			return ErrInvalidName
		}
		r.Name = &n
	}
	if r.Image != nil && *r.Image != "" && !isValidImageURL(*r.Image) {
		return ErrInvalidImage
	}
	return nil
}
