package app

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"
)

var (
	ErrEmptyField      = errors.New("app: empty field")
	ErrInvalidEmail    = errors.New("app: invalid email")
	ErrPasswordTooLong = errors.New("app: password too long")
	ErrEmailExists     = errors.New("app: email already registered")
	ErrSessionNotFound = errors.New("app: session not found")
)

const maxPasswordBytes = 72

type SignupResult struct {
	UserID string
	Token  string
}

type UserStore interface {
	CreateUserAndSession(ctx context.Context, email, nickname, passwordHash, userID, tokenDigest string, ttl time.Duration) error
	GetUserByDigest(ctx context.Context, tokenDigest string) (string, error)
}

type Hasher interface {
	Hash(password string) (string, error)
}

type Service struct {
	store  UserStore
	hasher Hasher
}

func New(store UserStore, hasher Hasher) *Service {
	return &Service{store: store, hasher: hasher}
}

func (s *Service) Signup(ctx context.Context, email, password, nickname string) (SignupResult, error) {
	email = strings.TrimSpace(email)
	nickname = strings.TrimSpace(nickname)

	if email == "" {
		return SignupResult{}, fmt.Errorf("signup: email: %w", ErrEmptyField)
	}
	if nickname == "" {
		return SignupResult{}, fmt.Errorf("signup: nickname: %w", ErrEmptyField)
	}
	if password == "" {
		return SignupResult{}, fmt.Errorf("signup: password: %w", ErrEmptyField)
	}
	if err := validateEmail(email); err != nil {
		return SignupResult{}, err
	}
	if len([]byte(password)) > maxPasswordBytes {
		return SignupResult{}, fmt.Errorf("signup: password: %w", ErrPasswordTooLong)
	}
	if err := ctx.Err(); err != nil {
		return SignupResult{}, fmt.Errorf("signup: %w", err)
	}

	hash, err := s.hasher.Hash(password)
	if err != nil {
		return SignupResult{}, fmt.Errorf("signup: hash password: %w", err)
	}

	id, err := newID()
	if err != nil {
		return SignupResult{}, fmt.Errorf("signup: new id: %w", err)
	}

	token, err := newToken()
	if err != nil {
		return SignupResult{}, fmt.Errorf("signup: new token: %w", err)
	}

	if err := s.store.CreateUserAndSession(ctx, email, nickname, hash, id, tokenDigest(token), SessionTTL); err != nil {
		if errors.Is(err, ErrEmailExists) {
			return SignupResult{}, fmt.Errorf("signup: email: %w", ErrEmailExists)
		}
		return SignupResult{}, fmt.Errorf("signup: create user: %w", err)
	}

	return SignupResult{UserID: id, Token: token}, nil
}

func (s *Service) UserByToken(ctx context.Context, token string) (string, error) {
	if token == "" {
		return "", fmt.Errorf("session: %w", ErrSessionNotFound)
	}
	userID, err := s.store.GetUserByDigest(ctx, tokenDigest(token))
	if err != nil {
		return "", err
	}
	return userID, nil
}

func validateEmail(email string) error {
	if len([]byte(email)) > 254 {
		return fmt.Errorf("signup: email: %w", ErrInvalidEmail)
	}
	if strings.ContainsAny(email, " \t\r\n") {
		return fmt.Errorf("signup: email: %w", ErrInvalidEmail)
	}

	addr, err := mail.ParseAddress(email)
	if err != nil {
		return fmt.Errorf("signup: email: %w", ErrInvalidEmail)
	}
	if addr.Address != email {
		return fmt.Errorf("signup: email: %w", ErrInvalidEmail)
	}
	domain := email
	if at := strings.LastIndex(email, "@"); at >= 0 && at < len(email)-1 {
		domain = email[at+1:]
	}
	if !strings.Contains(domain, ".") {
		return fmt.Errorf("signup: email: %w", ErrInvalidEmail)
	}
	return nil
}
