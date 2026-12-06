package authgo

import (
	"encoding/json"
	"errors"
	"net/http"
)

// handlerFunc : un handler qui renvoie une erreur. Les *Error deviennent des réponses
// JSON standardisées, tout le reste devient un 500 loggé.
type handlerFunc func(w http.ResponseWriter, r *http.Request) error

type statusResponse struct {
	Status bool `json:"status"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		return ErrInvalidBody
	}
	return nil
}

func (a *Auth) handle(fn handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := fn(w, r); err != nil {
			var ae *Error
			if errors.As(err, &ae) {
				writeJSON(w, ae.Status, ae)
				return
			}
			a.log.Error("authgo: erreur interne", "method", r.Method, "path", r.URL.Path, "err", err)
			writeJSON(w, ErrInternal.Status, ErrInternal)
		}
	}
}
