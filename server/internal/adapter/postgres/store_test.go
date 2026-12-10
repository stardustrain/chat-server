package postgres

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/chat-server/server/internal/app"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/crypto/bcrypt"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("PGTEST_URL")
	if dsn == "" {
		t.Skip("set PGTEST_URL to run PostgreSQL integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	schema := "chat_test_" + strings.ToLower(rand.Text())
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanupCtx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("remove test schema: %v", err)
		}
	})
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		target, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		params := target.Query()
		params.Set("search_path", schema)
		target.RawQuery = params.Encode()
		dsn = target.String()
	} else {
		dsn += " search_path=" + schema
	}
	files, err := filepath.Glob("../../../migrations/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("find migrations: %v (files %v)", err, files)
	}
	for _, file := range files {
		sql, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := Migrate(ctx, dsn, string(sql)); err != nil {
			t.Fatalf("apply %s: %v", file, err)
		}
	}
	store, err := New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestMigrateAndCreateUser(t *testing.T) {
	store := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	hasher := NewHasher()
	hash, err := hasher.Hash("s3cr3t")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}

	email := "alice@example.com"

	const ttl = 7 * 24 * time.Hour
	if err := store.CreateUserAndSession(ctx, email, "alice", hash, "11111111-1111-4111-8111-111111111111", "deadbeef", ttl); err != nil {
		t.Fatalf("CreateUserAndSession: %v", err)
	}

	var gotNick, gotHash string
	if err := store.pool.QueryRow(ctx,
		`SELECT nickname, password_hash FROM users WHERE email = $1`, email).
		Scan(&gotNick, &gotHash); err != nil {
		t.Fatalf("select: %v", err)
	}
	if gotNick != "alice" {
		t.Fatalf("stored nickname = %q, want alice", gotNick)
	}
	if gotHash != hash {
		t.Fatalf("stored hash = %q, want %q", gotHash, hash)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(gotHash), []byte("s3cr3t")); err != nil {
		t.Fatalf("stored hash does not verify the submitted password: %v", err)
	}

	var digest, userID string
	var expiresAt, createdAt time.Time
	if err := store.pool.QueryRow(ctx,
		`SELECT token_digest, user_id, expires_at, created_at FROM sessions WHERE user_id = $1`, "11111111-1111-4111-8111-111111111111").
		Scan(&digest, &userID, &expiresAt, &createdAt); err != nil {
		t.Fatalf("select session: %v", err)
	}
	if digest != "deadbeef" {
		t.Fatalf("stored token_digest = %q, want deadbeef (a digest, not a raw token)", digest)
	}
	if userID != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("session user_id = %q, want the created user id", userID)
	}
	if got := expiresAt.Sub(createdAt); got != ttl {
		t.Fatalf("session lifetime = %s, want %s", got, ttl)
	}
}

func TestConcurrentDuplicateEmailInsertsOnce(t *testing.T) {
	store := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	email := "concurrent@example.com"

	const n = 16
	errs := make([]error, n)
	done := make(chan struct{}, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer func() { done <- struct{}{} }()
			errs[i] = store.CreateUserAndSession(ctx, email, "nick", "$2b$10$hash",
				fmt.Sprintf("22222222-2222-4222-8222-%012d", i), fmt.Sprintf("digest-%d", i), 7*24*time.Hour)
		}(i)
	}
	for i := 0; i < n; i++ {
		<-done
	}

	one := 0
	for _, e := range errs {
		if e == nil {
			one++
		} else if !errors.Is(e, app.ErrEmailExists) {
			t.Fatalf("competing signup returned %v, want ErrEmailExists", e)
		}
	}
	if one != 1 {
		t.Fatalf("expected exactly 1 successful insert under concurrency, got %d (unique constraint must serialize)", one)
	}

	var count int
	if err := store.pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE email = $1`, email).Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 row for the email, got %d", count)
	}

	var sessionCount int
	if err := store.pool.QueryRow(ctx, `SELECT count(*) FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.email = $1`, email).Scan(&sessionCount); err != nil {
		t.Fatalf("session count: %v", err)
	}
	if sessionCount != 1 {
		t.Fatalf("expected exactly 1 session row, got %d", sessionCount)
	}
}

func TestIDCollisionDoesNotReportDuplicateEmail(t *testing.T) {
	store := newTestStore(t)
	ctx := t.Context()
	const id = "11111111-1111-4111-8111-111111111111"
	if err := store.CreateUserAndSession(ctx, "first@example.test", "first", "hash", id, "first", time.Hour); err != nil {
		t.Fatal(err)
	}
	err := store.CreateUserAndSession(ctx, "other@example.test", "other", "hash", id, "other", time.Hour)
	if err == nil || errors.Is(err, app.ErrEmailExists) {
		t.Fatalf("different emails with the same generated ID: got %v, want a storage error", err)
	}
}

func TestSessionInsertFailureRollsBackSignup(t *testing.T) {
	store := newTestStore(t)
	ctx := t.Context()
	const owner = "11111111-1111-4111-8111-111111111111"
	const other = "22222222-2222-4222-8222-222222222222"
	const digest = "same-digest"
	if err := store.CreateUserAndSession(ctx, "first@example.test", "first", "hash", owner, digest, time.Hour); err != nil {
		t.Fatal(err)
	}
	err := store.CreateUserAndSession(ctx, "second@example.test", "second", "hash", other, digest, time.Hour)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("duplicate session digest: got %v, want unique violation", err)
	}
	var exists bool
	if err := store.pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)", other).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("user survived failed session insert")
	}
	if got, err := store.GetUserByDigest(ctx, digest); err != nil || got != owner {
		t.Fatalf("original session owner = %q, %v", got, err)
	}
}

func TestGetUserByDigest(t *testing.T) {
	store := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	const digest = "abcdef0123456789abcdef"
	const uid = "55555555-5555-4555-8555-555555555555"
	email := "sess@example.com"

	if err := store.CreateUserAndSession(ctx, email, "sess", "$2b$10$hash", uid, digest, 7*24*time.Hour); err != nil {
		t.Fatalf("CreateUserAndSession: %v", err)
	}

	got, err := store.GetUserByDigest(ctx, digest)
	if err != nil {
		t.Fatalf("GetUserByDigest: %v", err)
	}
	if got != uid {
		t.Fatalf("GetUserByDigest = %q, want %q", got, uid)
	}

	_, err = store.GetUserByDigest(ctx, "nonexistent-digest")
	if !errors.Is(err, app.ErrSessionNotFound) {
		t.Fatalf("unknown digest: got %v, want ErrSessionNotFound", err)
	}
}

func TestGetUserByDigestExpires(t *testing.T) {
	store := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	const digest = "expired0123456789expired0"
	const uid = "66666666-6666-4666-8666-666666666666"
	email := "expired@example.com"

	if err := store.CreateUserAndSession(ctx, email, "expired", "$2b$10$hash", uid, digest, 7*24*time.Hour); err != nil {
		t.Fatalf("CreateUserAndSession: %v", err)
	}

	if _, err := store.pool.Exec(ctx, `UPDATE sessions SET expires_at = now() - interval '1 second' WHERE token_digest = $1`, digest); err != nil {
		t.Fatalf("expire: %v", err)
	}

	_, err := store.GetUserByDigest(ctx, digest)
	if !errors.Is(err, app.ErrSessionNotFound) {
		t.Fatalf("expired session: got %v, want ErrSessionNotFound", err)
	}
}

func TestNewFailsOnUnreachableDatabase(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := New(ctx, "postgres://user:pass@127.0.0.1:59999/db?sslmode=disable&connect_timeout=1")
	if err == nil {
		t.Fatal("expected error for unreachable database")
	}
}
