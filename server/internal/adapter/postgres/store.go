package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/chat-server/server/internal/app"
)

type Store struct {
	pool *pgxpool.Pool
}

func New(ctx context.Context, dsn string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("postgres: parse config: %w", err)
	}

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("postgres: new pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres: ping: %w", err)
	}
	return &Store{pool: pool}, nil
}

func (s *Store) Close() error {
	s.pool.Close()
	return nil
}

func (s *Store) CreateUserAndSession(ctx context.Context, email, nickname, passwordHash, userID, tokenDigest string, ttl time.Duration) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("postgres: begin tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	const insertUser = `INSERT INTO users (id, email, nickname, password_hash, created_at)
		VALUES ($1, $2, $3, $4, now())`
	if _, err := tx.Exec(ctx, insertUser, userID, email, nickname, passwordHash); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return app.ErrEmailExists
		}
		return fmt.Errorf("postgres: create user: %w", err)
	}

	const insertSession = `INSERT INTO sessions (user_id, token_digest, expires_at, created_at)
		VALUES ($1, $2, now() + $3::interval, now())`
	if _, err := tx.Exec(ctx, insertSession, userID, tokenDigest, duration(ttl)); err != nil {
		return fmt.Errorf("postgres: create session: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("postgres: commit tx: %w", err)
	}
	return nil
}

func (s *Store) GetUserByDigest(ctx context.Context, digest string) (string, error) {
	const stmt = `SELECT user_id FROM sessions
		WHERE token_digest = $1 AND expires_at > now()
		ORDER BY created_at DESC
		LIMIT 1`
	var userID string
	err := s.pool.QueryRow(ctx, stmt, digest).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", app.ErrSessionNotFound
	}
	if err != nil {
		return "", fmt.Errorf("postgres: get user by digest: %w", err)
	}
	return userID, nil
}

func duration(d time.Duration) string {
	secs := int64(d / time.Second)
	return fmt.Sprintf("%d seconds", secs)
}

func Migrate(ctx context.Context, dsn, sql string) error {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return fmt.Errorf("postgres: migrate parse config: %w", err)
	}

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("postgres: migrate new pool: %w", err)
	}
	defer pool.Close()

	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("postgres: migrate ping: %w", err)
	}

	for _, stmt := range splitStatements(sql) {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("postgres: migrate exec: %w", err)
		}
	}
	return nil
}

func splitStatements(sql string) []string {
	var out []string
	var b strings.Builder
	for _, line := range strings.Split(sql, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "--") {
			continue
		}
		b.WriteString(line)
		b.WriteString("\n")
		if strings.HasSuffix(strings.TrimRight(line, "\n"), ";") {
			out = append(out, strings.TrimRight(b.String(), "\n"))
			b.Reset()
		}
	}
	if strings.TrimSpace(b.String()) != "" {
		out = append(out, b.String())
	}
	return out
}
