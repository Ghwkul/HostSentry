package auth

import "testing"

func TestHashAndVerifyPassword(t *testing.T) {
	hash, err := HashPassword("Sup3rS3cure!Pass")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !VerifyPassword(hash, "Sup3rS3cure!Pass") {
		t.Fatal("expected valid password to verify")
	}
	if VerifyPassword(hash, "WrongPass123!") {
		t.Fatal("expected wrong password to fail verification")
	}
}

func TestEncryptDecryptSecret(t *testing.T) {
	key := "0123456789abcdef0123456789abcdef"
	enc, err := EncryptSecret(key, "smtp-secret-value")
	if err != nil {
		t.Fatalf("EncryptSecret failed: %v", err)
	}
	dec, err := DecryptSecret(key, enc)
	if err != nil {
		t.Fatalf("DecryptSecret failed: %v", err)
	}
	if dec != "smtp-secret-value" {
		t.Fatalf("got %q want smtp-secret-value", dec)
	}
	if _, err := DecryptSecret("wrong-key", enc); err == nil {
		t.Fatal("expected wrong key to fail decryption")
	}
}

func TestRBACViewerCanExportReportsOnly(t *testing.T) {
	if !HasPermission("viewer", "read") || !HasPermission("viewer", "reports:export") {
		t.Fatal("viewer must have read and reports:export")
	}
	for _, forbidden := range []string{"users:manage", "settings:manage", "assets:delete", "tokens:manage", "scans:run", "findings:write"} {
		if HasPermission("viewer", forbidden) {
			t.Fatalf("viewer must NOT have %s", forbidden)
		}
	}
	if !HasPermission("admin", "users:manage") || !HasPermission("admin", "settings:manage") {
		t.Fatal("admin must have full permissions")
	}
}
