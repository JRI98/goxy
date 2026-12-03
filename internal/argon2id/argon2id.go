package argon2id

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	SaltLen = 16
	time    = 1
	memory  = 64 * 1024
	threads = 1
	keyLen  = 32
)

// HashKDF32 derives a 32-byte key and random 16-byte salt from a non-empty password using Argon2id.
func HashKDF32(password []byte) (hash []byte, salt []byte, err error) {
	if len(password) == 0 {
		return nil, nil, errors.New("password must not be empty")
	}

	salt = make([]byte, SaltLen)
	_, _ = rand.Read(salt) // crypto/rand.Read never returns an error

	return argon2.IDKey(password, salt, time, memory, threads, keyLen), salt, nil
}

// VerifyKDF32 reports whether password and salt derive hash using Argon2id in constant time.
func VerifyKDF32(password []byte, hash []byte, salt []byte) (bool, error) {
	if len(password) == 0 {
		return false, errors.New("password must not be empty")
	}
	if len(hash) != keyLen {
		return false, fmt.Errorf("invalid hash length: %d", len(hash))
	}
	if len(salt) != SaltLen {
		return false, fmt.Errorf("invalid salt length: %d", len(salt))
	}

	passwordHash := argon2.IDKey(password, salt, time, memory, threads, keyLen)

	return subtle.ConstantTimeCompare(passwordHash, hash) == 1, nil
}
