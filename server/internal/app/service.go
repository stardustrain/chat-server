package app

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"
)

var (
	ErrEmptyField      = errors.New("app: empty field")
	ErrInvalidEmail    = errors.New("app: invalid email")
	ErrPasswordTooLong = errors.New("app: password too long")
	ErrEmailExists     = errors.New("app: email already registered")
)

const maxPasswordBytes = 72

type UserStore interface {
	CreateUser(ctx context.Context, email, nickname, passwordHash, id string) error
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

func (s *Service) Signup(ctx context.Context, email, password, nickname string) (string, error) {
	email = strings.TrimSpace(email)
	nickname = strings.TrimSpace(nickname)

	if email == "" {
		return "", fmt.Errorf("signup: email: %w", ErrEmptyField)
	}
	if nickname == "" {
		return "", fmt.Errorf("signup: nickname: %w", ErrEmptyField)
	}
	if password == "" {
		return "", fmt.Errorf("signup: password: %w", ErrEmptyField)
	}
	if err := validateEmail(email); err != nil {
		return "", err
	}
	if len([]byte(password)) > maxPasswordBytes {
		return "", fmt.Errorf("signup: password: %w", ErrPasswordTooLong)
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("signup: %w", err)
	}

	hash, err := s.hasher.Hash(password)
	if err != nil {
		return "", fmt.Errorf("signup: hash password: %w", err)
	}

	id, err := newID()
	if err != nil {
		return "", fmt.Errorf("signup: new id: %w", err)
	}

	if err := s.store.CreateUser(ctx, email, nickname, hash, id); err != nil {
		if errors.Is(err, ErrEmailExists) {
			return "", fmt.Errorf("signup: email: %w", ErrEmailExists)
		}
		return "", fmt.Errorf("signup: create user: %w", err)
	}

	return id, nil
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
