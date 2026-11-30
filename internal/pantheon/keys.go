package pantheon

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"strings"
)

// maxKeyFileBytes bounds every key file read so a misconfigured path (for
// example a device or a large log) cannot exhaust memory.
const maxKeyFileBytes = 64 * 1024

func readKeyFile(path string) ([]byte, error) {
	if path == "" {
		return nil, invalidKey("empty key path")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot open key file: %v", ErrInvalidKey, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: cannot read key file: %v", ErrInvalidKey, err)
	}
	if len(data) > maxKeyFileBytes {
		return nil, invalidKey("key file too large")
	}
	return data, nil
}

// LoadHMACSecretFile reads an HS256 secret from path, trims trailing CR/LF
// and requires at least MinHMACSecretBytes. Errors never contain the secret.
func LoadHMACSecretFile(path string) ([]byte, error) {
	data, err := readKeyFile(path)
	if err != nil {
		return nil, err
	}
	secret := bytes.TrimRight(data, "\r\n")
	if len(secret) < MinHMACSecretBytes {
		return nil, invalidKey("hmac secret too short")
	}
	return append([]byte(nil), secret...), nil
}

func decodeSinglePEM(data []byte, wantType string) ([]byte, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != wantType {
		return nil, invalidKey("expected PEM block " + wantType)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, invalidKey("unexpected data after PEM block")
	}
	if len(block.Headers) != 0 {
		return nil, invalidKey("unexpected PEM headers")
	}
	return block.Bytes, nil
}

// LoadEd25519PrivateKeyPEM reads a PKCS#8 "PRIVATE KEY" PEM file holding an
// Ed25519 key.
func LoadEd25519PrivateKeyPEM(path string) (ed25519.PrivateKey, error) {
	data, err := readKeyFile(path)
	if err != nil {
		return nil, err
	}
	der, err := decodeSinglePEM(data, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, invalidKey("malformed PKCS#8 private key")
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok || len(priv) != ed25519.PrivateKeySize {
		return nil, invalidKey("private key is not Ed25519")
	}
	return priv, nil
}

// LoadEd25519PublicKeyPEM reads a PKIX "PUBLIC KEY" PEM file holding an
// Ed25519 key.
func LoadEd25519PublicKeyPEM(path string) (ed25519.PublicKey, error) {
	data, err := readKeyFile(path)
	if err != nil {
		return nil, err
	}
	der, err := decodeSinglePEM(data, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, invalidKey("malformed PKIX public key")
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, invalidKey("public key is not Ed25519")
	}
	return pub, nil
}

// LoadEd25519PublicKeyMap loads public keys from entries of the form
// "kid=/path/to/pub.pem" or "/path/to/pub.pem" (the default key, kid "").
// An entry is split at its first "=" only when the text before it is a valid
// key ID, so paths that themselves contain "=" still load as default keys.
// Duplicate key IDs are rejected.
func LoadEd25519PublicKeyMap(entries []string) (map[string]ed25519.PublicKey, error) {
	if len(entries) == 0 {
		return nil, invalidKey("no public key entries")
	}
	out := make(map[string]ed25519.PublicKey, len(entries))
	for _, entry := range entries {
		kid, path := "", entry
		if i := strings.IndexByte(entry, '='); i >= 0 && ValidateKeyID(entry[:i]) {
			kid, path = entry[:i], entry[i+1:]
		}
		if path == "" {
			return nil, invalidKey("empty key path")
		}
		if _, dup := out[kid]; dup {
			return nil, invalidKey("duplicate key id")
		}
		pub, err := LoadEd25519PublicKeyPEM(path)
		if err != nil {
			return nil, err
		}
		out[kid] = pub
	}
	return out, nil
}

// GenerateEd25519KeypairPEM generates a fresh Ed25519 key pair encoded as a
// PKCS#8 private key PEM and a PKIX public key PEM.
func GenerateEd25519KeypairPEM() (privPEM, pubPEM []byte, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: key generation failed", ErrInvalidKey)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, invalidKey("cannot encode private key")
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, nil, invalidKey("cannot encode public key")
	}
	privPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	return privPEM, pubPEM, nil
}
