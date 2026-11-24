package postgres

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func testDSN() (string, bool) {
	dsn := os.Getenv("PGTEST_URL")
	if dsn == "" {
		dsn = os.Getenv("DATABASE_URL")
	}
	if dsn == "" {
		return "", false
	}
	return dsn, true
}

func migrationSQL(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../../migrations/0001_init.sql")
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}
	return string(data)
}

func newTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dsn, ok := testDSN()
	if !ok {
		t.Skip("PGTEST_URL/DATABASE_URL not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)

	if err := Migrate(ctx, dsn, migrationSQL(t)); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	store, err := New(ctx, dsn)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, dsn
}

func TestMigrateAndCreateUser(t *testing.T) {
	store, _ := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	hasher := NewHasher()
	hash, err := hasher.Hash("s3cr3t")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if !strings.HasPrefix(hash, "$2") {
		t.Fatalf("hash %q is not a bcrypt hash", hash)
	}

	email := "alice@example.com"
	if _, err := store.pool.Exec(ctx, `DELETE FROM users WHERE email = $1`, email); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	t.Cleanup(func() { _, _ = store.pool.Exec(ctx, `DELETE FROM users WHERE email = $1`, email) })

	if err := store.CreateUser(ctx, email, "alice", hash, "11111111-1111-4111-8111-111111111111"); err != nil {
		t.Fatalf("CreateUser: %v", err)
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
	if strings.Contains(gotHash, "s3cr3t") {
		t.Fatalf("stored hash leaks the plaintext password")
	}
}

func TestConcurrentDuplicateEmailInsertsOnce(t *testing.T) {
	store, _ := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	email := "concurrent@example.com"
	if _, err := store.pool.Exec(ctx, `DELETE FROM users WHERE email = $1`, email); err != nil {
		t.Fatalf("cleanup: %v", err)
	}

	const n = 16
	errs := make([]error, n)
	done := make(chan struct{}, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer func() { done <- struct{}{} }()
			errs[i] = store.CreateUser(ctx, email, "nick", "$2b$10$hash", "22222222-2222-4222-8222-222222222222")
		}(i)
	}
	for i := 0; i < n; i++ {
		<-done
	}

	one := 0
	for _, e := range errs {
		if e == nil {
			one++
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
}

func TestDuplicateEmailReturnsError(t *testing.T) {
	store, _ := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	email := "dup@example.com"
	if _, err := store.pool.Exec(ctx, `DELETE FROM users WHERE email = $1`, email); err != nil {
		t.Fatalf("cleanup: %v", err)
	}

	if err := store.CreateUser(ctx, email, "a", "$2b$10$hash", "33333333-3333-4333-8333-333333333333"); err != nil {
		t.Fatalf("first CreateUser: %v", err)
	}

	err := store.CreateUser(ctx, email, "b", "$2b$10$hash", "44444444-4444-4444-8444-444444444444")
	if err == nil {
		t.Fatal("expected duplicate email to fail")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "email already registered") {
		t.Fatalf("error = %v, want it to surface the duplicate-email case", err)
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
