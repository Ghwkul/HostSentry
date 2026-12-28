package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argonTime    = 1
	argonMemory  = 64 * 1024 // 64 MiB
	argonThreads = 2
	argonKeyLen  = 32
	saltLen      = 16
)

// RolePermissions defines the 6-role enterprise RBAC permission matrix.
// Note: viewer explicitly retains read + reports:export so scoped users can download reports.
var RolePermissions = map[string][]string{
	"admin": {
		"*",
		"read",
		"reports:export",
		"findings:write",
		"scans:run",
		"sync:run",
		"tokens:manage",
		"assets:delete",
		"approvals:write",
		"users:manage",
		"settings:manage",
		"audit:read",
	},
	"sec_analyst": {
		"read",
		"reports:export",
		"findings:write",
		"sync:run",
		"scans:run",
		"audit:read",
	},
	"patch_operator": {
		"read",
		"reports:export",
		"scans:run",
	},
	"patch_approver": {
		"read",
		"reports:export",
		"approvals:write",
		"findings:write",
		"audit:read",
	},
	"auditor": {
		"read",
		"reports:export",
		"audit:read",
	},
	"viewer": {
		"read",
		"reports:export",
	},
}

// ValidRole returns true if role is one of the 6 supported RBAC roles.
func ValidRole(role string) bool {
	_, ok := RolePermissions[strings.ToLower(strings.TrimSpace(role))]
	return ok
}

// PermissionsForRole returns a copy of permissions assigned to role.
func PermissionsForRole(role string) []string {
	perms, ok := RolePermissions[strings.ToLower(strings.TrimSpace(role))]
	if !ok {
		return nil
	}
	out := make([]string, len(perms))
	copy(out, perms)
	return out
}

// HasPermission checks whether role grants perm.
func HasPermission(role, perm string) bool {
	perms, ok := RolePermissions[strings.ToLower(strings.TrimSpace(role))]
	if !ok {
		return false
	}
	for _, p := range perms {
		if p == "*" || p == perm {
			return true
		}
	}
	return false
}

// HashPassword hashes a plaintext password with Argon2id and a random 16-byte salt.
// Format: argon2id$m=65536,t=1,p=2$<b64salt>$<b64hash>
func HashPassword(password string) (string, error) {
	if len(password) < 8 {
		return "", errors.New("password must be at least 8 characters")
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("argon2id$m=%d,t=%d,p=%d$%s$%s",
		argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(sum),
	), nil
}

// VerifyPassword compares a plaintext password against an Argon2id encoded hash in constant time.
func VerifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "argon2id" {
		return false
	}
	var mem uint32
	var t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[1], "m=%d,t=%d,p=%d", &mem, &t, &p); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	actual := argon2.IDKey([]byte(password), salt, t, mem, p, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// GenerateSessionToken creates a cryptographically random 32-byte hex session token.
func GenerateSessionToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "pg_ses_" + hex.EncodeToString(buf), nil
}

// HashToken returns lowercase hex SHA-256 of a session or bearer token.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func deriveAESKey(secretKey string) ([32]byte, error) {
	if strings.TrimSpace(secretKey) == "" {
		return [32]byte{}, errors.New("APP_SECRET_KEY is not configured")
	}
	return sha256.Sum256([]byte(secretKey)), nil
}

// EncryptSecret encrypts sensitive values (e.g. SMTP password) using AES-256-GCM.
func EncryptSecret(secretKey, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	key, err := deriveAESKey(secretKey)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext), nil
}

// DecryptSecret decrypts an AES-256-GCM value previously produced by EncryptSecret.
func DecryptSecret(secretKey, encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	if !strings.HasPrefix(encoded, "enc:v1:") {
		return "", errors.New("invalid encrypted secret format")
	}
	key, err := deriveAESKey(secretKey)
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, "enc:v1:"))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns {
		return "", errors.New("ciphertext too short")
	}
	nonce, ct := raw[:ns], raw[ns:]
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}
