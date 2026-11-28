package authgo

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	totpPeriod      = 30
	totpDigits      = 6
	backupCodeCount = 10
	// 31 caractères sans ambigus (pas de i, l, o, 0, 1) ; 248 = 31 × 8 sert au tirage sans biais.
	backupAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"
)

// hotp : RFC 4226 (HMAC-SHA1, troncature dynamique).
func hotp(secret []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, secret)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[off]&0x7f) << 24) | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])
	return fmt.Sprintf("%06d", code%1000000)
}

// totpMatch : RFC 6238, fenêtre ±1 pas (±30 s) pour absorber le décalage d'horloge.
// Renvoie le pas (time-step) qui correspond, pour empêcher le rejeu.
func totpMatch(secret []byte, input string, now time.Time) (int64, bool) {
	input = strings.ReplaceAll(input, " ", "")
	if len(input) != totpDigits {
		return 0, false
	}
	step := now.Unix() / totpPeriod
	var matched int64
	ok := false
	for d := int64(-1); d <= 1; d++ { // pas de sortie anticipée : temps constant
		if subtle.ConstantTimeCompare([]byte(hotp(secret, uint64(step+d))), []byte(input)) == 1 {
			matched, ok = step+d, true
		}
	}
	return matched, ok
}

func totpSecretString(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}

// totpURI : format otpauth:// lu par Google Authenticator, 1Password, Authy... (à afficher en QR code).
func totpURI(issuer, account, secretB32 string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{
		"secret":    {secretB32},
		"issuer":    {issuer},
		"algorithm": {"SHA1"},
		"digits":    {"6"},
		"period":    {"30"},
	}
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// Chiffrement du secret TOTP au repos : AES-256-GCM, lié à l'utilisateur via les données associées.
func encryptSecret(key []byte, aad string, plain []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(gcm.Seal(nonce, nonce, plain, []byte(aad))), nil
}

func decryptSecret(key []byte, aad, enc string) ([]byte, error) {
	raw, err := base64.RawStdEncoding.DecodeString(enc)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("secret chiffré trop court")
	}
	return gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(aad))
}

func randomBackupCode() string {
	b := make([]byte, 0, 10)
	buf := make([]byte, 16)
	for len(b) < 10 {
		_, _ = rand.Read(buf)
		for _, x := range buf {
			if x < 248 && len(b) < 10 {
				b = append(b, backupAlphabet[x%31])
			}
		}
	}
	return string(b[:5]) + "-" + string(b[5:])
}

func generateBackupCodes() []string {
	codes := make([]string, backupCodeCount)
	for i := range codes {
		codes[i] = randomBackupCode()
	}
	return codes
}

func hashBackupCode(s string) string {
	s = strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(s))
	return hashToken(s)
}
