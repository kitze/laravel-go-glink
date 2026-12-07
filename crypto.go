package glink

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
)

const (
	cipherVersionPrefix = "v1:"

	hkdfInfoOAuthTokens = "laravel-go-glink:oauth-tokens:v1"
	hkdfInfoEmailProofs = "laravel-go-glink:email-proofs:v1"
	hkdfInfoOAuthState  = "laravel-go-glink:oauth-state-cookie:v1"
)

var (
	// ErrMissingEncryptionSecret is returned when an operation requires
	// Config.EncryptionSecret to be set.
	ErrMissingEncryptionSecret = errors.New("glink: encryption secret is required")
	// ErrInvalidCiphertext is returned when decrypting malformed or tampered ciphertext.
	ErrInvalidCiphertext = errors.New("glink: invalid or tampered ciphertext")
)

// Crypto derives domain-separated AES-256-GCM keys via HKDF-SHA256 from
// EncryptionSecret for OAuth tokens at rest, email proofs at rest, and signed
// HttpOnly OAuth state cookies.
type Crypto struct {
	oauthTokenAEAD cipher.AEAD
	emailProofAEAD cipher.AEAD
	oauthStateAEAD cipher.AEAD
}

// NewCrypto creates a Crypto helper derived from secret via HKDF-SHA256.
func NewCrypto(secret string) (*Crypto, error) {
	if strings.TrimSpace(secret) == "" {
		return nil, ErrMissingEncryptionSecret
	}
	secretBytes := []byte(secret)

	oauthAEAD, err := deriveAES256GCM(secretBytes, hkdfInfoOAuthTokens)
	if err != nil {
		return nil, err
	}
	proofAEAD, err := deriveAES256GCM(secretBytes, hkdfInfoEmailProofs)
	if err != nil {
		return nil, err
	}
	stateAEAD, err := deriveAES256GCM(secretBytes, hkdfInfoOAuthState)
	if err != nil {
		return nil, err
	}

	return &Crypto{
		oauthTokenAEAD: oauthAEAD,
		emailProofAEAD: proofAEAD,
		oauthStateAEAD: stateAEAD,
	}, nil
}

func deriveAES256GCM(secret []byte, info string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, secret, nil, info, 32)
	if err != nil {
		return nil, fmt.Errorf("glink: hkdf derive %q: %w", info, err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("glink: aes init: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("glink: gcm init: %w", err)
	}
	return aead, nil
}

func sealString(aead cipher.AEAD, plaintext string, aad []byte) (string, error) {
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("glink: generate nonce: %w", err)
	}
	sealed := aead.Seal(nonce, nonce, []byte(plaintext), aad)
	return cipherVersionPrefix + base64.RawURLEncoding.EncodeToString(sealed), nil
}

func openString(aead cipher.AEAD, ciphertext string, aad []byte) (string, error) {
	if !strings.HasPrefix(ciphertext, cipherVersionPrefix) {
		return "", ErrInvalidCiphertext
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(ciphertext, cipherVersionPrefix))
	if err != nil {
		return "", ErrInvalidCiphertext
	}
	nonceSize := aead.NonceSize()
	if len(raw) < nonceSize+aead.Overhead() {
		return "", ErrInvalidCiphertext
	}
	nonce, payload := raw[:nonceSize], raw[nonceSize:]
	plain, err := aead.Open(nil, nonce, payload, aad)
	if err != nil {
		return "", ErrInvalidCiphertext
	}
	return string(plain), nil
}

// EncryptOAuthToken encrypts an OAuth access or refresh token for storage at rest.
func (c *Crypto) EncryptOAuthToken(plaintext string) (string, error) {
	if c == nil {
		return "", ErrMissingEncryptionSecret
	}
	return sealString(c.oauthTokenAEAD, plaintext, []byte(hkdfInfoOAuthTokens))
}

// DecryptOAuthToken decrypts an encrypted OAuth token.
func (c *Crypto) DecryptOAuthToken(ciphertext string) (string, error) {
	if c == nil {
		return "", ErrMissingEncryptionSecret
	}
	return openString(c.oauthTokenAEAD, ciphertext, []byte(hkdfInfoOAuthTokens))
}

// EncryptEmailProof encrypts a verified email challenge proof token for storage at rest.
func (c *Crypto) EncryptEmailProof(plaintext string) (string, error) {
	if c == nil {
		return "", ErrMissingEncryptionSecret
	}
	return sealString(c.emailProofAEAD, plaintext, []byte(hkdfInfoEmailProofs))
}

// DecryptEmailProof decrypts a stored email challenge proof token.
func (c *Crypto) DecryptEmailProof(ciphertext string) (string, error) {
	if c == nil {
		return "", ErrMissingEncryptionSecret
	}
	return openString(c.emailProofAEAD, ciphertext, []byte(hkdfInfoEmailProofs))
}

// OAuthStatePayload is sealed inside the HttpOnly OAuth state cookie during
// /api/glink/account/connect and verified during /api/glink/account/callback.
type OAuthStatePayload struct {
	State        string `json:"state"`
	CodeVerifier string `json:"code_verifier"`
	OwnerID      string `json:"owner_id"`
	ReturnTo     string `json:"return_to,omitempty"`
	Popup        bool   `json:"popup,omitempty"`
	Exp          int64  `json:"exp"`
}

// SealOAuthState encrypts and authenticates an OAuthStatePayload for use in an
// HttpOnly cookie.
func (c *Crypto) SealOAuthState(payload OAuthStatePayload) (string, error) {
	if c == nil {
		return "", ErrMissingEncryptionSecret
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("glink: marshal oauth state: %w", err)
	}
	return sealString(c.oauthStateAEAD, string(raw), []byte(hkdfInfoOAuthState))
}

// OpenOAuthState decrypts and verifies a sealed OAuth state cookie value.
func (c *Crypto) OpenOAuthState(cookieValue string) (*OAuthStatePayload, error) {
	if c == nil {
		return nil, ErrMissingEncryptionSecret
	}
	plain, err := openString(c.oauthStateAEAD, cookieValue, []byte(hkdfInfoOAuthState))
	if err != nil {
		return nil, err
	}
	var payload OAuthStatePayload
	if err := json.Unmarshal([]byte(plain), &payload); err != nil {
		return nil, ErrInvalidCiphertext
	}
	return &payload, nil
}

// GeneratePKCE generates a RFC 7636 PKCE S256 verifier and challenge pair.
func GeneratePKCE() (verifier, challenge string, err error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", "", fmt.Errorf("glink: generate pkce verifier: %w", err)
	}
	verifier = base64.RawURLEncoding.EncodeToString(buf)
	challenge = PKCEChallengeS256(verifier)
	return verifier, challenge, nil
}

// PKCEChallengeS256 computes base64url(sha256(verifier)) without padding.
func PKCEChallengeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// GenerateStateToken generates a 256-bit cryptographically random state string.
func GenerateStateToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("glink: generate state token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// ConstantTimeEqual reports whether a and b are equal in constant time.
func ConstantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// SafeReturnTo validates a post-OAuth returnTo path against open-redirect attacks.
// Only relative same-origin paths starting with a single "/" (never "//", "/\",
// absolute URLs, schemes, or control characters) are accepted; invalid values
// return "".
func SafeReturnTo(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if !strings.HasPrefix(trimmed, "/") {
		return ""
	}
	if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/\\") {
		return ""
	}
	if strings.ContainsAny(trimmed, "\\\r\n\t\x00") {
		return ""
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return ""
		}
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	if parsed.Scheme != "" || parsed.Host != "" || parsed.Opaque != "" {
		return ""
	}
	if !strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(parsed.Path, "//") {
		return ""
	}
	return parsed.RequestURI()
}
