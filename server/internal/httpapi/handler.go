package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"example.com/chat-server/server/internal/app"
)

const DefaultCookieName = "session"

type Signuper interface {
	Signup(ctx context.Context, email, password, nickname string) (app.SignupResult, error)
}

type Sessioner interface {
	UserByToken(ctx context.Context, token string) (string, error)
}

type Config struct {
	CookieName string
	Secure     bool
}

func New(cfg Config, s Signuper, session Sessioner) http.Handler {
	if cfg.CookieName == "" {
		cfg.CookieName = DefaultCookieName
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /signup", func(w http.ResponseWriter, r *http.Request) {
		handleSignup(w, r, s, cfg)
	})
	mux.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
		handleMe(w, r, session, cfg)
	})
	return mux
}

type signupRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Nickname string `json:"nickname"`
}

type signupResponse struct {
	UserID string `json:"user_id"`
}

func handleSignup(w http.ResponseWriter, r *http.Request, s Signuper, cfg Config) {
	var req signupRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if dec.More() {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}

	if req.Email == "" || req.Password == "" || req.Nickname == "" {
		writeError(w, http.StatusBadRequest, "missing field")
		return
	}

	result, err := s.Signup(r.Context(), req.Email, req.Password, req.Nickname)
	if err != nil {
		writeError(w, statusFor(err), "signup failed")
		return
	}

	cookie := &http.Cookie{
		Name:     cfg.CookieName,
		Value:    result.Token,
		Path:     "/",
		MaxAge:   int(app.SessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   cfg.Secure,
	}
	http.SetCookie(w, cookie)

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(signupResponse{UserID: result.UserID})
}

func handleMe(w http.ResponseWriter, r *http.Request, session Sessioner, cfg Config) {
	cookie, err := r.Cookie(cfg.CookieName)
	if err != nil || cookie.Value == "" {
		writeError(w, http.StatusUnauthorized, "missing session")
		return
	}

	userID, err := session.UserByToken(r.Context(), cookie.Value)
	if err != nil {
		if errors.Is(err, app.ErrSessionNotFound) {
			writeError(w, http.StatusUnauthorized, "invalid session")
			return
		}
		writeError(w, http.StatusInternalServerError, "session lookup failed")
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(signupResponse{UserID: userID})
}

func statusFor(err error) int {
	switch {
	case errors.Is(err, app.ErrEmptyField),
		errors.Is(err, app.ErrInvalidEmail),
		errors.Is(err, app.ErrPasswordTooLong):
		return http.StatusBadRequest
	case errors.Is(err, app.ErrEmailExists):
		return http.StatusConflict
	default:
		return http.StatusInternalServerError
	}
}

func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
