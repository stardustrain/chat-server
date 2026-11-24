package app

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

const SessionTTL = 7 * 24 * time.Hour

func newToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func tokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
