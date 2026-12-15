// Package crypto provides envelope encryption and HMAC hashing for PII.
//
// Field-level design:
//   - username  → plaintext (identifier)
//   - phone     → HMAC-SHA256 (searchable) + AES-256-GCM envelope (display)
//   - full_name → AES-256-GCM envelope only
//
// Envelope encryption:
//   - One 32-byte master key per environment (in env, never in DB)
//   - One 32-byte HMAC key per environment (in env, never in DB)
//   - Per-record: generate random 32-byte DEK → encrypt data with DEK
//     → encrypt DEK with master key → store both
//
// Ciphertext format (v1):
//
//	Ciphertext = [version byte][nonce][ciphertext][tag]
//	The version byte lets v2 read v1 data without a data migration.
package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// ============================================================
// Errors
// ============================================================

var (
	ErrDecryptFailed = errors.New("decryption failed")
	ErrInvalidKey    = errors.New("key must be exactly 32 bytes")
	ErrKeyIDMismatch = errors.New("record was encrypted with a different master key")
	ErrUnknownFormat = errors.New("unknown ciphertext format version")
)

// ============================================================
// Format constants
// ============================================================

const (
	// maxPlaintextBytes caps a single field. 64 KB is 10× any name/phone/email.
	maxPlaintextBytes = 64 * 1024

	// ciphertextVersionV1 is the first byte of every Ciphertext this Manager produces.
	// Future versions use a different value and a different dispatch in Decrypt.
	ciphertextVersionV1 byte = 0x01

	// aadPrefixV1 is prepended to the purpose in the AAD. Binds version + purpose
	// to the ciphertext so cross-column replay and downgrade attacks both fail.
	aadPrefixV1 = "mr-store:v1:"
)

// ============================================================
// Manager
// ============================================================

// Manager holds the master key (for envelope encryption) and HMAC key
// (for searchable hashes). Construct once at startup, reuse for process lifetime.
type Manager struct {
	masterKey []byte
	hmacKey   []byte
	keyID     uuid.UUID
}

// NewManager decodes base64 keys and returns a ready Manager.
// Both keys must decode to exactly 32 bytes.
func NewManager(masterKeyB64, hmacKeyB64 string, keyID uuid.UUID) (*Manager, error) {
	masterKey, err := base64.StdEncoding.DecodeString(masterKeyB64)
	if err != nil {
		return nil, fmt.Errorf("decode master key: %w", err)
	}
	hmacKey, err := base64.StdEncoding.DecodeString(hmacKeyB64)
	if err != nil {
		return nil, fmt.Errorf("decode hmac key: %w", err)
	}
	if len(masterKey) != 32 {
		return nil, fmt.Errorf("master key: %w", ErrInvalidKey)
	}
	if len(hmacKey) != 32 {
		return nil, fmt.Errorf("hmac key: %w", ErrInvalidKey)
	}
	return &Manager{masterKey: masterKey, hmacKey: hmacKey, keyID: keyID}, nil
}

// KeyID returns the UUID identifying the current master key version.
func (m *Manager) KeyID() uuid.UUID { return m.keyID }

// ============================================================
// SealedBytes
// ============================================================

// SealedBytes is the result of Encrypt. Store all three fields together.
type SealedBytes struct {
	Ciphertext []byte    // [version][nonce][ct][tag]
	WrappedDEK string    // base64([nonce][ct][tag]) — DEK sealed with master key
	KeyID      uuid.UUID // which master key version
}

// ============================================================
// Encrypt
// ============================================================

// Encrypt seals data with envelope encryption.
//
// purpose is a short label ("phone", "full_name") mixed into the AAD so a
// ciphertext from one column can't be replayed into another.
func (m *Manager) Encrypt(plaintext []byte, purpose string) (SealedBytes, error) {
	if purpose == "" {
		return SealedBytes{}, errors.New("purpose is required (e.g. \"phone\", \"full_name\")")
	}
	if len(plaintext) == 0 {
		return SealedBytes{}, nil
	}
	if len(plaintext) > maxPlaintextBytes {
		return SealedBytes{}, fmt.Errorf("plaintext exceeds %d bytes", maxPlaintextBytes)
	}

	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return SealedBytes{}, fmt.Errorf("generate DEK: %w", err)
	}
	defer zeroBytes(dek)

	aad := []byte(aadPrefixV1 + purpose)

	// Encrypt data with DEK
	rawCiphertext, err := aesGCMEncrypt(dek, plaintext, aad)
	if err != nil {
		return SealedBytes{}, fmt.Errorf("encrypt data: %w", err)
	}

	// Prepend version byte
	ciphertext := make([]byte, 0, 1+len(rawCiphertext))
	ciphertext = append(ciphertext, ciphertextVersionV1)
	ciphertext = append(ciphertext, rawCiphertext...)

	// Wrap DEK with master key
	wrappedDEKBytes, err := aesGCMEncrypt(m.masterKey, dek, aad)
	if err != nil {
		return SealedBytes{}, fmt.Errorf("wrap DEK: %w", err)
	}

	return SealedBytes{
		Ciphertext: ciphertext,
		WrappedDEK: base64.StdEncoding.EncodeToString(wrappedDEKBytes),
		KeyID:      m.keyID,
	}, nil
}

// ============================================================
// Decrypt
// ============================================================

// Decrypt reverses Encrypt. purpose must match the value passed to Encrypt.
func (m *Manager) Decrypt(s SealedBytes, purpose string) ([]byte, error) {
	if purpose == "" {
		return nil, errors.New("purpose is required")
	}
	if len(s.Ciphertext) == 0 {
		return nil, nil
	}
	if s.KeyID != m.keyID {
		return nil, fmt.Errorf("%w: record=%s current=%s", ErrKeyIDMismatch, s.KeyID, m.keyID)
	}

	// Dispatch on format version
	var aad []byte
	var ctWithNonce []byte
	switch s.Ciphertext[0] {
	case ciphertextVersionV1:
		aad = []byte(aadPrefixV1 + purpose)
		ctWithNonce = s.Ciphertext[1:]
	default:
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnknownFormat, s.Ciphertext[0])
	}

	wrappedDEK, err := base64.StdEncoding.DecodeString(s.WrappedDEK)
	if err != nil {
		return nil, fmt.Errorf("decode wrapped DEK: %w", err)
	}

	dek, err := aesGCMDecrypt(m.masterKey, wrappedDEK, aad)
	if err != nil {
		return nil, fmt.Errorf("unwrap DEK: %w", err)
	}
	defer zeroBytes(dek)

	plaintext, err := aesGCMDecrypt(dek, ctWithNonce, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt data: %w", err)
	}
	return plaintext, nil
}

// ============================================================
// Hash — for searchable equality (phone lookup)
// ============================================================

// Hash returns an HMAC-SHA256 hex string. Deterministic — same input + same
// HMAC key always yields the same output. Used for phone lookup, not display.
func (m *Manager) Hash(plaintext []byte) string {
	mac := hmac.New(sha256.New, m.hmacKey)
	mac.Write(plaintext)
	return hex.EncodeToString(mac.Sum(nil))
}

// ============================================================
// Internal AES-GCM helpers
// ============================================================

func aesGCMEncrypt(key, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

func aesGCMDecrypt(key, ctWithNonce, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ctWithNonce) < gcm.NonceSize() {
		return nil, ErrDecryptFailed
	}
	nonce := ctWithNonce[:gcm.NonceSize()]
	ct := ctWithNonce[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, aad)
}

// zeroBytes best-effort wipes a slice. Compiler may optimize this in theory,
// but for defense-in-depth it's worth keeping. Use after DEK is no longer needed.
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// unused import guard — bytes is used in tests
var _ = bytes.Equal
