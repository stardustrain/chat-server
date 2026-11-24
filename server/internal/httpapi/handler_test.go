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
	id    string
	got   signupRequest
	calls int
}

func (f *fakeSignuper) Signup(_ context.Context, email, password, nickname string) (string, error) {
	f.calls++
	f.got = signupRequest{Email: email, Password: password, Nickname: nickname}
	if f.err != nil {
		return "", f.err
	}
	return f.id, nil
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
	f := &fakeSignuper{id: "11111111-1111-4111-8111-111111111111"}
	h := New(f)

	rec := doSignup(t, h, `{"email":"a@b.com","password":"secret","nickname":"nick"}`)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusCreated)
	}

	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out["user_id"] != f.id {
		t.Fatalf("user_id = %v, want %q", out["user_id"], f.id)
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
	resp := rec.Result()
	if len(resp.Cookies()) != 0 {
		t.Fatalf("response set %d cookies, want none", len(resp.Cookies()))
	}
	if got := rec.Header().Get("Cache-Control"); got == "" {
		t.Fatalf("expected Cache-Control: no-store, got %q", got)
	}

	if f.got.Email != "a@b.com" || f.got.Password != "secret" || f.got.Nickname != "nick" {
		t.Fatalf("forwarded request = %+v", f.got)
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
			h := New(f)
			rec := doSignup(t, h, c.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
			}
			if f.calls != 0 {
				t.Fatalf("Signup must not be called for a malformed request, got %d calls", f.calls)
			}
		})
	}
}

func TestSignupInvalidEmail(t *testing.T) {
	f := &fakeSignuper{err: app.ErrInvalidEmail}
	h := New(f)
	rec := doSignup(t, h, `{"email":"bad","password":"secret","nickname":"nick"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestSignupPasswordTooLong(t *testing.T) {
	f := &fakeSignuper{err: app.ErrPasswordTooLong}
	h := New(f)
	rec := doSignup(t, h, `{"email":"a@b.com","password":"x","nickname":"nick"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestSignupDuplicateEmail(t *testing.T) {
	f := &fakeSignuper{err: app.ErrEmailExists}
	h := New(f)
	rec := doSignup(t, h, `{"email":"a@b.com","password":"secret","nickname":"nick"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusConflict)
	}
}

func TestSignupInternalError(t *testing.T) {
	f := &fakeSignuper{err: errors.New("db down")}
	h := New(f)
	rec := doSignup(t, h, `{"email":"a@b.com","password":"secret","nickname":"nick"}`)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	if strings.Contains(rec.Body.String(), "db down") {
		t.Fatalf("response leaks internal error detail: %q", rec.Body.String())
	}
}

func TestSignupMalformedJSON(t *testing.T) {
	f := &fakeSignuper{}
	h := New(f)
	for _, body := range []string{`{not json`, `{}`, `{"email":"a@b.com","password":"pw","nickname":"n"} trailing`, `{"email":"a@b.com","password":"pw","nickname":"n"}{"email":"x@y.com"}`} {
		rec := doSignup(t, h, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body %q: status = %d, want %d", body, rec.Code, http.StatusBadRequest)
		}
		if f.calls != 0 {
			t.Fatalf("Signup must not be called for body %q, got %d calls", body, f.calls)
		}
		f.calls = 0
	}
}

func TestSignupMethodNotAllowed(t *testing.T) {
	f := &fakeSignuper{}
	h := New(f)
	req := httptest.NewRequest(http.MethodGet, "/signup", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusNotFound {
		t.Fatalf("GET /signup status = %d, want 405/404", rec.Code)
	}
}

func TestSignupNoCookieSet(t *testing.T) {
	f := &fakeSignuper{id: "id"}
	h := New(f)
	rec := doSignup(t, h, `{"email":"a@b.com","password":"secret","nickname":"nick"}`)
	for _, c := range rec.Result().Cookies() {
		t.Fatalf("response set cookie %q", c.Name)
	}
}
