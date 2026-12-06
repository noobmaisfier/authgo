package authgo

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// argon2id, paramètres minimum recommandés par l'OWASP (19 MiB, t=2, p=1).
const (
	argonTime       uint32 = 2
	argonMemory     uint32 = 19 * 1024
	argonThreads    uint8  = 1
	argonKeyLen     uint32 = 32
	argonSaltLen           = 16
	argonMaxMemory  uint32 = 512 * 1024
	argonMaxTime    uint32 = 16
	argonMaxThreads uint8  = 16
)

var b64 = base64.RawStdEncoding

func (a *Auth) hashPassword(pw string) (string, error) {
	cfg := a.cfg.EmailAndPassword.Argon2
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(pw), salt, cfg.Time, cfg.Memory, cfg.Threads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, cfg.Memory, cfg.Time, cfg.Threads, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

func verifyPassword(pw, encoded string) bool {
	parts := strings.Split(encoded, "$") // "", "argon2id", "v=19", "m=..,t=..,p=..", salt, hash
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false
	}
	if m == 0 || m > argonMaxMemory || t == 0 || t > argonMaxTime || p == 0 || p > argonMaxThreads {
		return false
	}
	salt, err := b64.DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return false
	}
	want, err := b64.DecodeString(parts[5])
	if err != nil || len(want) == 0 || len(want) > 128 {
		return false
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}
