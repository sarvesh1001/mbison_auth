package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// buildTestManager returns a Manager with deterministic test keys.
// 32 bytes of 0xAA for master, 32 bytes of 0xBB for HMAC.
func buildTestManager(t *testing.T) *Manager {
	t.Helper()
	masterKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xAA}, 32))
	hmacKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xBB}, 32))
	m, err := NewManager(masterKey, hmacKey, uuid.New())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return m
}

func TestRoundTrip(t *testing.T) {
	m := buildTestManager(t)
	cases := []struct {
		purpose string
		value   []byte
	}{
		{"phone", []byte("+917206583437")},
		{"full_name", []byte("Ramesh Kumar")},
		{"full_name", []byte("रमेश कुमार")}, // Hindi names work too
		{"phone", []byte("+14155552671")},   // international
	}
	for _, c := range cases {
		sealed, err := m.Encrypt(c.value, c.purpose)
		if err != nil {
			t.Fatalf("Encrypt(%s): %v", c.purpose, err)
		}
		got, err := m.Decrypt(sealed, c.purpose)
		if err != nil {
			t.Fatalf("Decrypt(%s): %v", c.purpose, err)
		}
		if !bytes.Equal(got, c.value) {
			t.Fatalf("%s: got %q want %q", c.purpose, got, c.value)
		}
	}
}

func TestEmptyPlaintext(t *testing.T) {
	m := buildTestManager(t)
	sealed, err := m.Encrypt(nil, "full_name")
	if err != nil {
		t.Fatalf("Encrypt(empty): %v", err)
	}
	if len(sealed.Ciphertext) != 0 {
		t.Fatal("expected empty ciphertext")
	}
	got, err := m.Decrypt(sealed, "full_name")
	if err != nil {
		t.Fatalf("Decrypt(empty): %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected empty plaintext, got %q", got)
	}
}

func TestWrongPurposeFails(t *testing.T) {
	m := buildTestManager(t)
	sealed, _ := m.Encrypt([]byte("+917206583437"), "phone")
	if _, err := m.Decrypt(sealed, "full_name"); err == nil {
		t.Fatal("expected decryption to fail with wrong purpose")
	}
}

func TestWrongKeyFails(t *testing.T) {
	m1 := buildTestManager(t)
	m2MasterKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xCC}, 32))
	m2HMACKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xDD}, 32))
	m2, _ := NewManager(m2MasterKey, m2HMACKey, m1.KeyID()) // same keyID!

	sealed, _ := m1.Encrypt([]byte("hello"), "full_name")
	if _, err := m2.Decrypt(sealed, "full_name"); err == nil {
		t.Fatal("expected decryption to fail with wrong master key")
	}
}

func TestWrongKeyIDFails(t *testing.T) {
	m1 := buildTestManager(t)
	m2, _ := NewManager(
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xAA}, 32)),
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xBB}, 32)),
		uuid.New(), // different key ID
	)
	sealed, _ := m1.Encrypt([]byte("hello"), "full_name")
	_, err := m2.Decrypt(sealed, "full_name")
	if err == nil || !strings.Contains(err.Error(), "different master key") {
		t.Fatalf("expected key ID mismatch, got: %v", err)
	}
}

func TestTamperedCiphertextFails(t *testing.T) {
	m := buildTestManager(t)
	sealed, _ := m.Encrypt([]byte("+917206583437"), "phone")
	// Flip a byte in the middle
	sealed.Ciphertext[len(sealed.Ciphertext)/2] ^= 0xFF
	if _, err := m.Decrypt(sealed, "phone"); err == nil {
		t.Fatal("expected decryption to fail on tampered ciphertext")
	}
}

func TestUnknownVersionFails(t *testing.T) {
	m := buildTestManager(t)
	sealed, _ := m.Encrypt([]byte("hello"), "full_name")
	sealed.Ciphertext[0] = 0xFF // unknown version
	_, err := m.Decrypt(sealed, "full_name")
	if err == nil || !strings.Contains(err.Error(), "unknown ciphertext format") {
		t.Fatalf("expected unknown format error, got: %v", err)
	}
}

func TestEmptyPurposeFails(t *testing.T) {
	m := buildTestManager(t)
	if _, err := m.Encrypt([]byte("x"), ""); err == nil {
		t.Fatal("expected error on empty purpose for Encrypt")
	}
	sealed, _ := m.Encrypt([]byte("x"), "phone")
	if _, err := m.Decrypt(sealed, ""); err == nil {
		t.Fatal("expected error on empty purpose for Decrypt")
	}
}

func TestOversizedPlaintextFails(t *testing.T) {
	m := buildTestManager(t)
	tooLarge := make([]byte, maxPlaintextBytes+1)
	rand.Read(tooLarge)
	if _, err := m.Encrypt(tooLarge, "full_name"); err == nil {
		t.Fatal("expected error on oversized plaintext")
	}
}

func TestHashDeterministic(t *testing.T) {
	m := buildTestManager(t)
	h1 := m.Hash([]byte("+917206583437"))
	h2 := m.Hash([]byte("+917206583437"))
	if h1 != h2 {
		t.Fatal("hash must be deterministic")
	}
	if len(h1) != 64 {
		t.Fatalf("expected 64 hex chars, got %d", len(h1))
	}
	// Different inputs → different hashes
	h3 := m.Hash([]byte("+917206583438"))
	if h1 == h3 {
		t.Fatal("different inputs must produce different hashes")
	}
}

func TestHashStableAcrossManagers(t *testing.T) {
	// Same HMAC key → same hash, regardless of master key ID
	masterKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xAA}, 32))
	hmacKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xBB}, 32))
	m1, _ := NewManager(masterKey, hmacKey, uuid.New())
	m2, _ := NewManager(masterKey, hmacKey, uuid.New())
	if m1.Hash([]byte("+917206583437")) != m2.Hash([]byte("+917206583437")) {
		t.Fatal("same HMAC key must produce same hash regardless of key ID")
	}
}
