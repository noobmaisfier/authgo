package authgo

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// keyring : une clé courante (qui chiffre) et d'anciennes clés (qui ne servent qu'à lire). Chaque secret chiffré
// porte l'identifiant de sa clé (« 3fa9c0d1.<données> ») : après un changement de clé, authgo sait laquelle
// utiliser, et RotateEncryptionKeys ré-chiffre les anciennes données avec la clé courante, sans interruption.
//
// Les secrets écrits avant l'introduction du trousseau n'ont pas de préfixe : ils sont lus en essayant chaque clé.
type keyring struct {
	primary   []byte
	primaryID string
	byID      map[string][]byte
	all       [][]byte // courante d'abord
}

func keyID(k []byte) string {
	sum := sha256.Sum256(k)
	return hex.EncodeToString(sum[:4])
}

func newKeyring(primary []byte, previous [][]byte) (*keyring, error) {
	if len(primary) != 32 {
		return nil, errors.New("authgo: la clé de chiffrement doit faire exactement 32 octets")
	}
	k := &keyring{primary: primary, primaryID: keyID(primary), byID: map[string][]byte{}, all: [][]byte{primary}}
	k.byID[k.primaryID] = primary
	for _, p := range previous {
		if len(p) != 32 {
			return nil, errors.New("authgo: les anciennes clés de chiffrement doivent faire exactement 32 octets")
		}
		id := keyID(p)
		if _, dup := k.byID[id]; dup {
			continue
		}
		k.byID[id] = p
		k.all = append(k.all, p)
	}
	return k, nil
}

func (k *keyring) encrypt(aad string, plain []byte) (string, error) {
	enc, err := encryptSecret(k.primary, aad, plain)
	if err != nil {
		return "", err
	}
	return k.primaryID + "." + enc, nil
}

var errUnreadableSecret = errors.New("secret chiffré illisible avec les clés configurées (ancienne clé retirée trop tôt ?)")

// decrypt renvoie le clair, et si le secret est déjà chiffré avec la clé courante (format à jour).
func (k *keyring) decrypt(aad, enc string) (plain []byte, current bool, err error) {
	if id, body, ok := strings.Cut(enc, "."); ok {
		key, found := k.byID[id]
		if !found {
			return nil, false, errUnreadableSecret
		}
		plain, err := decryptSecret(key, aad, body)
		if err != nil {
			return nil, false, errUnreadableSecret
		}
		return plain, id == k.primaryID, nil
	}
	for _, key := range k.all { // ancien format sans identifiant de clé
		if plain, err := decryptSecret(key, aad, enc); err == nil {
			return plain, false, nil
		}
	}
	return nil, false, errUnreadableSecret
}
