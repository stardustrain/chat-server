package postgres

import (
	"fmt"

	"golang.org/x/crypto/bcrypt"
)

type Hasher struct {
	cost int
}

func NewHasher() *Hasher {
	return &Hasher{cost: bcrypt.DefaultCost}
}

func (h *Hasher) Hash(password string) (string, error) {
	if h.cost < bcrypt.MinCost {
		h.cost = bcrypt.MinCost
	}
	if h.cost > bcrypt.MaxCost {
		return "", fmt.Errorf("postgres: bcrypt cost %d exceeds max %d", h.cost, bcrypt.MaxCost)
	}

	sum, err := bcrypt.GenerateFromPassword([]byte(password), h.cost)
	if err != nil {
		return "", fmt.Errorf("postgres: bcrypt hash: %w", err)
	}
	return string(sum), nil
}
