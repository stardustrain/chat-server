package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"example.com/chat-server/server/internal/adapter/postgres"
	"example.com/chat-server/server/internal/app"
	"example.com/chat-server/server/internal/httpapi"
)

func main() {
	if err := run(context.Background()); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	addr := env("ADDR", "127.0.0.1:8080")
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		return errors.New("main: DATABASE_URL is required")
	}
	dir := env("MIGRATIONS", "migrations")

	if err := migrate(ctx, dsn, dir); err != nil {
		return err
	}

	store, err := postgres.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer func() {
		if err := store.Close(); err != nil {
			log.Printf("close store: %v", err)
		}
	}()

	svc := app.New(store, postgres.NewHasher())
	handler := httpapi.New(httpapi.Config{
		CookieName: env("COOKIE_NAME", httpapi.DefaultCookieName),
		Secure:     secureCookie(),
	}, svc, svc)

	return serve(srvFor(addr, handler), ctx, addr)
}

func migrate(ctx context.Context, dsn, dir string) error {
	sql, err := loadMigrations(dir)
	if err != nil {
		return err
	}
	return postgres.Migrate(ctx, dsn, sql)
}

func loadMigrations(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	var b strings.Builder
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return "", err
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func srvFor(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
}

func serve(srv *http.Server, ctx context.Context, addr string) error {
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errc := make(chan error, 1)
	go func() {
		log.Printf("listening on %s", addr)
		err := srv.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errc <- err
	}()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		log.Print("shutting down")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		return nil
	}
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func secureCookie() bool {
	switch strings.ToLower(env("COOKIE_SECURE", "false")) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
