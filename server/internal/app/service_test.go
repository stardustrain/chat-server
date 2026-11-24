package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeStore struct {
	created      []userRow
	session      sessionRow
	err          error
	ctx          context.Context
	calls        int
	byEmail      map[string]bool
	getUser      string
	getUserErr   error
	getUserCalls int
}

type userRow struct {
	id           string
	email        string
	nickname     string
	passwordHash string
}

type sessionRow struct {
	userID      string
	tokenDigest string
	ttl         time.Duration
}

type ctxKey string

const markerKey ctxKey = "marker"

func (f *fakeStore) CreateUserAndSession(ctx context.Context, email, nickname, passwordHash, id, tokenDigest string, ttl time.Duration) error {
	f.calls++
	f.ctx = ctx
	f.created = append(f.created, userRow{id: id, email: email, nickname: nickname, passwordHash: passwordHash})
	f.session = sessionRow{userID: id, tokenDigest: tokenDigest, ttl: ttl}
	if f.byEmail != nil && f.byEmail[email] {
		return ErrEmailExists
	}
	if f.byEmail != nil {
		f.byEmail[email] = true
	}
	return f.err
}

func (f *fakeStore) GetUserByDigest(ctx context.Context, digest string) (string, error) {
	f.getUserCalls++
	return f.getUser, f.getUserErr
}

type recordingHasher struct {
	got   string
	hash  string
	err   error
	calls int
}

func (h *recordingHasher) Hash(password string) (string, error) {
	h.calls++
	h.got = password
	if h.err != nil {
		return "", h.err
	}
	return h.hash, nil
}

func TestSignup(t *testing.T) {
	t.Run("success returns generated id and stores row", func(t *testing.T) {
		store := &fakeStore{byEmail: map[string]bool{}}
		hasher := &recordingHasher{hash: "$2b$10$hashed"}
		svc := New(store, hasher)

		res, err := svc.Signup(context.Background(), "a@b.com", "secret", "nick")
		if err != nil {
			t.Fatalf("Signup: %v", err)
		}
		if res.UserID == "" || len(res.UserID) != 36 {
			t.Fatalf("id = %q, want a 36-char uuid", res.UserID)
		}
		if res.Token == "" || len(res.Token) != 64 {
			t.Fatalf("token = %q, want a 64-char opaque token", res.Token)
		}
		if store.calls != 1 {
			t.Fatalf("CreateUserAndSession calls = %d, want 1", store.calls)
		}
		row := store.created[0]
		if row.email != "a@b.com" {
			t.Fatalf("stored email = %q", row.email)
		}
		if row.nickname != "nick" {
			t.Fatalf("stored nickname = %q", row.nickname)
		}
		if row.passwordHash != "$2b$10$hashed" {
			t.Fatalf("stored hash = %q, want the bcrypt output, never the plaintext", row.passwordHash)
		}
		if row.id != res.UserID {
			t.Fatalf("stored id = %q, want returned id %q", row.id, res.UserID)
		}
		if store.session.userID != res.UserID {
			t.Fatalf("session user id = %q, want %q", store.session.userID, res.UserID)
		}
		if store.session.tokenDigest == res.Token {
			t.Fatal("stored token digest must not equal the raw token")
		}
		if store.session.tokenDigest != tokenDigest(res.Token) {
			t.Fatalf("stored digest = %q, want %q", store.session.tokenDigest, tokenDigest(res.Token))
		}
		if store.session.ttl != SessionTTL {
			t.Fatalf("stored ttl = %v, want %v", store.session.ttl, SessionTTL)
		}
	})

	t.Run("session ttl is 7 days", func(t *testing.T) {
		if SessionTTL != 7*24*time.Hour {
			t.Fatalf("SessionTTL = %v, want 7 days", SessionTTL)
		}
	})

	t.Run("trims surrounding whitespace", func(t *testing.T) {
		store := &fakeStore{byEmail: map[string]bool{}}
		svc := New(store, &recordingHasher{hash: "h"})
		if _, err := svc.Signup(context.Background(), "  a@b.com  ", "pw", "  nick  "); err != nil {
			t.Fatalf("Signup: %v", err)
		}
		row := store.created[0]
		if row.email != "a@b.com" || row.nickname != "nick" {
			t.Fatalf("trim failed: email=%q nickname=%q", row.email, row.nickname)
		}
	})

	t.Run("duplicate email surfaces ErrEmailExists and inserts nothing new", func(t *testing.T) {
		store := &fakeStore{byEmail: map[string]bool{"a@b.com": true}}
		svc := New(store, &recordingHasher{hash: "h"})
		_, err := svc.Signup(context.Background(), "a@b.com", "pw", "nick")
		if !errors.Is(err, ErrEmailExists) {
			t.Fatalf("expected ErrEmailExists, got %v", err)
		}
		if store.calls != 1 {
			t.Fatalf("CreateUser calls = %d, want 1 (the failed insert)", store.calls)
		}
	})

	t.Run("duplicate nickname is allowed", func(t *testing.T) {
		store := &fakeStore{byEmail: map[string]bool{}}
		svc := New(store, &recordingHasher{hash: "h"})
		if _, err := svc.Signup(context.Background(), "a@b.com", "pw", "nick"); err != nil {
			t.Fatalf("first Signup: %v", err)
		}
		if _, err := svc.Signup(context.Background(), "b@b.com", "pw", "nick"); err != nil {
			t.Fatalf("second Signup with same nickname must succeed, got %v", err)
		}
	})

	t.Run("empty email", func(t *testing.T) {
		store := &fakeStore{}
		svc := New(store, &recordingHasher{})
		if _, err := svc.Signup(context.Background(), "  ", "pw", "nick"); !errors.Is(err, ErrEmptyField) {
			t.Fatalf("expected ErrEmptyField, got %v", err)
		}
		if store.calls != 0 {
			t.Fatalf("no insert on empty email, got %d calls", store.calls)
		}
	})

	t.Run("empty password", func(t *testing.T) {
		store := &fakeStore{}
		svc := New(store, &recordingHasher{})
		if _, err := svc.Signup(context.Background(), "a@b.com", "", "nick"); !errors.Is(err, ErrEmptyField) {
			t.Fatalf("expected ErrEmptyField, got %v", err)
		}
		if store.calls != 0 {
			t.Fatalf("no insert on empty password, got %d calls", store.calls)
		}
	})

	t.Run("empty nickname", func(t *testing.T) {
		store := &fakeStore{}
		svc := New(store, &recordingHasher{})
		if _, err := svc.Signup(context.Background(), "a@b.com", "pw", "  "); !errors.Is(err, ErrEmptyField) {
			t.Fatalf("expected ErrEmptyField, got %v", err)
		}
		if store.calls != 0 {
			t.Fatalf("no insert on empty nickname, got %d calls", store.calls)
		}
	})

	t.Run("invalid email", func(t *testing.T) {
		store := &fakeStore{}
		svc := New(store, &recordingHasher{})
		for _, bad := range []string{"nodot", "a@b", "a@@b.com", "Alice <a@b.com>", "<a@b.com>", "\"a@b.com\""} {
			if _, err := svc.Signup(context.Background(), bad, "pw", "nick"); !errors.Is(err, ErrInvalidEmail) {
				t.Fatalf("email %q: expected ErrInvalidEmail, got %v", bad, err)
			}
		}
		if store.calls != 0 {
			t.Fatalf("no insert on invalid email, got %d calls", store.calls)
		}
	})

	t.Run("password over 72 bytes rejected without truncation", func(t *testing.T) {
		store := &fakeStore{}
		hasher := &recordingHasher{hash: "h"}
		svc := New(store, hasher)
		long := strings.Repeat("a", 73)
		_, err := svc.Signup(context.Background(), "a@b.com", long, "nick")
		if !errors.Is(err, ErrPasswordTooLong) {
			t.Fatalf("expected ErrPasswordTooLong, got %v", err)
		}
		if store.calls != 0 {
			t.Fatalf("no insert on too-long password, got %d calls", store.calls)
		}
		if hasher.calls != 0 {
			t.Fatalf("hasher must not be invoked on over-long password, got %d calls", hasher.calls)
		}
	})

	t.Run("password exactly 72 bytes is accepted", func(t *testing.T) {
		store := &fakeStore{byEmail: map[string]bool{}}
		hasher := &recordingHasher{hash: "h"}
		svc := New(store, hasher)
		if _, err := svc.Signup(context.Background(), "a@b.com", strings.Repeat("a", 72), "nick"); err != nil {
			t.Fatalf("Signup with 72-byte password: %v", err)
		}
		if len([]byte(hasher.got)) != 72 {
			t.Fatalf("hasher received %d bytes, want 72", len([]byte(hasher.got)))
		}
	})

	t.Run("hasher error wraps and no insert", func(t *testing.T) {
		store := &fakeStore{}
		svc := New(store, &recordingHasher{err: errors.New("boom")})
		_, err := svc.Signup(context.Background(), "a@b.com", "pw", "nick")
		if err == nil {
			t.Fatal("expected error from hasher")
		}
		if store.calls != 0 {
			t.Fatalf("no insert when hashing fails, got %d calls", store.calls)
		}
	})

	t.Run("store error wraps but is not ErrEmailExists", func(t *testing.T) {
		store := &fakeStore{err: errors.New("db down")}
		svc := New(store, &recordingHasher{hash: "h"})
		_, err := svc.Signup(context.Background(), "a@b.com", "pw", "nick")
		if err == nil || errors.Is(err, ErrEmailExists) {
			t.Fatalf("expected wrapped non-ErrEmailExists error, got %v", err)
		}
	})

	t.Run("canceled context before store call", func(t *testing.T) {
		store := &fakeStore{}
		svc := New(store, &recordingHasher{hash: "h"})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := svc.Signup(ctx, "a@b.com", "pw", "nick")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if store.calls != 0 {
			t.Fatalf("no insert on canceled context, got %d calls", store.calls)
		}
	})

	t.Run("context forwarded to store", func(t *testing.T) {
		store := &fakeStore{byEmail: map[string]bool{}}
		svc := New(store, &recordingHasher{hash: "h"})
		ctx := context.WithValue(context.Background(), markerKey, "x")
		if _, err := svc.Signup(ctx, "a@b.com", "pw", "nick"); err != nil {
			t.Fatalf("Signup: %v", err)
		}
		if store.ctx == nil || store.ctx.Value(markerKey) != "x" {
			t.Fatal("store did not receive the caller context")
		}
	})
}

func TestUserByToken(t *testing.T) {
	t.Run("returns user id for a known digest", func(t *testing.T) {
		store := &fakeStore{getUser: "user-123"}
		svc := New(store, &recordingHasher{hash: "h"})
		uid, err := svc.UserByToken(context.Background(), "abc")
		if err != nil {
			t.Fatalf("UserByToken: %v", err)
		}
		if uid != "user-123" {
			t.Fatalf("UserByToken = %q, want user-123", uid)
		}
	})

	t.Run("empty token yields ErrSessionNotFound without store call", func(t *testing.T) {
		store := &fakeStore{}
		svc := New(store, &recordingHasher{})
		_, err := svc.UserByToken(context.Background(), "")
		if !errors.Is(err, ErrSessionNotFound) {
			t.Fatalf("expected ErrSessionNotFound, got %v", err)
		}
		if store.getUserCalls != 0 {
			t.Fatalf("store must not be consulted for an empty token, got %d calls", store.getUserCalls)
		}
	})

	t.Run("not-found propagates ErrSessionNotFound", func(t *testing.T) {
		store := &fakeStore{getUserErr: ErrSessionNotFound}
		svc := New(store, &recordingHasher{})
		_, err := svc.UserByToken(context.Background(), "unknown")
		if !errors.Is(err, ErrSessionNotFound) {
			t.Fatalf("expected ErrSessionNotFound, got %v", err)
		}
	})
}

func TestTokenUniqueness(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		token, err := newToken()
		if err != nil {
			t.Fatalf("newToken: %v", err)
		}
		if len(token) != 64 {
			t.Fatalf("token = %q, want 64 hex chars (32 bytes)", token)
		}
		if seen[token] {
			t.Fatalf("newToken returned a duplicate: %q", token)
		}
		seen[token] = true
	}
}

func TestTokenDigest(t *testing.T) {
	d1 := tokenDigest("secret-token")
	if len(d1) != 64 {
		t.Fatalf("digest = %q, want 64 hex chars (sha256)", d1)
	}
	if d1 == "secret-token" {
		t.Fatal("digest must not equal the raw token")
	}
	if tokenDigest("secret-token") != d1 {
		t.Fatal("tokenDigest must be deterministic")
	}
	if tokenDigest("other") == d1 {
		t.Fatal("distinct tokens must produce distinct digests")
	}
}

func TestNewID(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id, err := newID()
		if err != nil {
			t.Fatalf("newID: %v", err)
		}
		if len(id) != 36 || strings.Count(id, "-") != 4 {
			t.Fatalf("id = %q, want canonical uuid form", id)
		}
		if id[14] != '4' {
			t.Fatalf("version nibble = %c, want 4", id[14])
		}
		if seen[id] {
			t.Fatalf("newID returned a duplicate: %q", id)
		}
		seen[id] = true
	}
}
