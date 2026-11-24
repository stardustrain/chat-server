package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"example.com/chat-server/server/internal/app"
)

type fakeSignuper struct {
	err   error
	res   app.SignupResult
	got   signupRequest
	calls int
}

func (f *fakeSignuper) Signup(_ context.Context, email, password, nickname string) (app.SignupResult, error) {
	f.calls++
	f.got = signupRequest{Email: email, Password: password, Nickname: nickname}
	if f.err != nil {
		return app.SignupResult{}, f.err
	}
	return f.res, nil
}

type fakeSessioner struct {
	err    error
	userID string
	got    string
	calls  int
}

func (f *fakeSessioner) UserByToken(_ context.Context, token string) (string, error) {
	f.calls++
	f.got = token
	if f.err != nil {
		return "", f.err
	}
	return f.userID, nil
}

func newHandler(s Signuper, session Sessioner) http.Handler {
	return New(Config{Secure: false}, s, session)
}

func doSignup(t *testing.T, s http.Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/signup", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func TestSignupSuccess(t *testing.T) {
	f := &fakeSignuper{res: app.SignupResult{UserID: "11111111-1111-4111-8111-111111111111", Token: "opaque-token-xyz"}}
	h := newHandler(f, nil)

	rec := doSignup(t, h, `{"email":"a@b.com","password":"secret","nickname":"nick"}`)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusCreated)
	}

	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out["user_id"] != f.res.UserID {
		t.Fatalf("user_id = %v, want %q", out["user_id"], f.res.UserID)
	}
	if _, leaked := out["password"]; leaked {
		t.Fatalf("response leaks password field: %v", out)
	}
	if _, leaked := out["password_hash"]; leaked {
		t.Fatalf("response leaks password_hash field: %v", out)
	}
	if _, leaked := out["token"]; leaked {
		t.Fatalf("response leaks a token field: %v", out)
	}
	if _, leaked := out["cookie"]; leaked {
		t.Fatalf("response leaks a cookie field: %v", out)
	}

	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("response set %d cookies, want 1", len(cookies))
	}
	c := cookies[0]
	if c.Name != "session" {
		t.Fatalf("cookie name = %q, want session", c.Name)
	}
	if c.Value != "opaque-token-xyz" {
		t.Fatalf("cookie value = %q, want the raw opaque token", c.Value)
	}
	if !c.HttpOnly {
		t.Fatalf("cookie must be HttpOnly")
	}
	if c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie SameSite = %v, want Lax", c.SameSite)
	}
	if c.Path != "/" {
		t.Fatalf("cookie path = %q, want /", c.Path)
	}
	if c.Secure {
		t.Fatalf("cookie must not be Secure on local HTTP")
	}
	if got := rec.Header().Get("Cache-Control"); got == "" {
		t.Fatalf("expected Cache-Control: no-store, got %q", got)
	}

	if f.got.Email != "a@b.com" || f.got.Password != "secret" || f.got.Nickname != "nick" {
		t.Fatalf("forwarded request = %+v", f.got)
	}
}

func TestSignupSuccessSecureCookie(t *testing.T) {
	f := &fakeSignuper{res: app.SignupResult{UserID: "id", Token: "tok"}}
	h := New(Config{Secure: true}, f, nil)

	rec := doSignup(t, h, `{"email":"a@b.com","password":"secret","nickname":"nick"}`)

	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("response set %d cookies, want 1", len(cookies))
	}
	if !cookies[0].Secure {
		t.Fatalf("cookie must be Secure when configured for production HTTPS")
	}
}

func TestSignupSuccessCookieMaxAgeMatchesTTL(t *testing.T) {
	f := &fakeSignuper{res: app.SignupResult{UserID: "id", Token: "tok"}}
	h := newHandler(f, nil)
	rec := doSignup(t, h, `{"email":"a@b.com","password":"secret","nickname":"nick"}`)
	c := rec.Result().Cookies()[0]
	if c.MaxAge != int(app.SessionTTL.Seconds()) {
		t.Fatalf("cookie MaxAge = %d, want %d (7 days)", c.MaxAge, int(app.SessionTTL.Seconds()))
	}
}

func TestSignupMissingField(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"empty body", ""},
		{"missing email", `{"password":"secret","nickname":"nick"}`},
		{"missing password", `{"email":"a@b.com","nickname":"nick"}`},
		{"missing nickname", `{"email":"a@b.com","password":"secret"}`},
		{"empty email value", `{"email":"","password":"secret","nickname":"nick"}`},
		{"empty password value", `{"email":"a@b.com","password":"","nickname":"nick"}`},
		{"empty nickname value", `{"email":"a@b.com","password":"secret","nickname":""}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeSignuper{}
			h := newHandler(f, nil)
			rec := doSignup(t, h, c.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
			}
			if f.calls != 0 {
				t.Fatalf("Signup must not be called for a malformed request, got %d calls", f.calls)
			}
			if len(rec.Result().Cookies()) != 0 {
				t.Fatalf("failed signup must not set a cookie, got %d", len(rec.Result().Cookies()))
			}
		})
	}
}

func TestSignupInvalidEmail(t *testing.T) {
	f := &fakeSignuper{err: app.ErrInvalidEmail}
	h := newHandler(f, nil)
	rec := doSignup(t, h, `{"email":"bad","password":"secret","nickname":"nick"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("failed signup must not set a cookie, got %d", len(rec.Result().Cookies()))
	}
}

func TestSignupPasswordTooLong(t *testing.T) {
	f := &fakeSignuper{err: app.ErrPasswordTooLong}
	h := newHandler(f, nil)
	rec := doSignup(t, h, `{"email":"a@b.com","password":"x","nickname":"nick"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestSignupDuplicateEmail(t *testing.T) {
	f := &fakeSignuper{err: app.ErrEmailExists}
	h := newHandler(f, nil)
	rec := doSignup(t, h, `{"email":"a@b.com","password":"secret","nickname":"nick"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusConflict)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("duplicate-email signup must not set a cookie, got %d", len(rec.Result().Cookies()))
	}
}

func TestSignupInternalError(t *testing.T) {
	f := &fakeSignuper{err: errors.New("db down")}
	h := newHandler(f, nil)
	rec := doSignup(t, h, `{"email":"a@b.com","password":"secret","nickname":"nick"}`)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	if strings.Contains(rec.Body.String(), "db down") {
		t.Fatalf("response leaks internal error detail: %q", rec.Body.String())
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("failed signup must not set a cookie, got %d", len(rec.Result().Cookies()))
	}
}

func TestSignupMalformedJSON(t *testing.T) {
	f := &fakeSignuper{}
	h := newHandler(f, nil)
	for _, body := range []string{`{not json`, `{}`, `{"email":"a@b.com","password":"pw","nickname":"n"} trailing`, `{"email":"a@b.com","password":"pw","nickname":"n"}{"email":"x@y.com"}`} {
		rec := doSignup(t, h, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body %q: status = %d, want %d", body, rec.Code, http.StatusBadRequest)
		}
		if f.calls != 0 {
			t.Fatalf("Signup must not be called for body %q, got %d calls", body, f.calls)
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Fatalf("malformed body must not set a cookie, got %d", len(rec.Result().Cookies()))
		}
		f.calls = 0
	}
}

func TestSignupMethodNotAllowed(t *testing.T) {
	f := &fakeSignuper{}
	h := newHandler(f, nil)
	req := httptest.NewRequest(http.MethodGet, "/signup", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusNotFound {
		t.Fatalf("GET /signup status = %d, want 405/404", rec.Code)
	}
}

func TestMeReturnsUserID(t *testing.T) {
	session := &fakeSessioner{userID: "11111111-1111-4111-8111-111111111111"}
	h := newHandler(nil, session)

	req := httptest.NewRequest(http.MethodGet, "/me", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: "opaque-token"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out["user_id"] != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("user_id = %v, want the session user id", out["user_id"])
	}
	if session.got != "opaque-token" {
		t.Fatalf("sessioner received token = %q, want opaque-token", session.got)
	}
}

func TestMeMissingCookie(t *testing.T) {
	h := newHandler(nil, &fakeSessioner{})
	req := httptest.NewRequest(http.MethodGet, "/me", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestMeInvalidCookie(t *testing.T) {
	session := &fakeSessioner{err: app.ErrSessionNotFound}
	h := newHandler(nil, session)
	req := httptest.NewRequest(http.MethodGet, "/me", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: "bogus"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestMeEmptyCookieValue(t *testing.T) {
	session := &fakeSessioner{userID: "id"}
	h := newHandler(nil, session)
	req := httptest.NewRequest(http.MethodGet, "/me", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: ""})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if session.calls != 0 {
		t.Fatalf("sessioner must not be consulted for an empty cookie, got %d calls", session.calls)
	}
}
