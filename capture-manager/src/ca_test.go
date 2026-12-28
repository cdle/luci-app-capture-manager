package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCaptureAuthorityPermissionsAndReuse(t *testing.T) {
	directory := t.TempDir()
	if err := generateCaptureAuthority(directory); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(directory, "ca.pem")
	keyPath := filepath.Join(directory, "ca.key")
	certInfo, err := os.Stat(certPath)
	if err != nil || certInfo.Mode().Perm() != 0644 {
		t.Fatalf("unexpected certificate mode: %v, %v", certInfo, err)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil || keyInfo.Mode().Perm() != 0600 {
		t.Fatalf("unexpected private key mode: %v, %v", keyInfo, err)
	}
	first, err := loadOrGenerateCaptureAuthority(directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0644); err != nil {
		t.Fatal(err)
	}
	second, err := loadOrGenerateCaptureAuthority(directory)
	if err != nil {
		t.Fatal(err)
	}
	if string(first.certificate.Raw) != string(second.certificate.Raw) || first.privateKey.D.Cmp(second.privateKey.D) != 0 {
		t.Fatal("existing CA was replaced on reload")
	}
	keyInfo, _ = os.Stat(keyPath)
	if keyInfo.Mode().Perm() != 0600 {
		t.Fatal("private key permissions were not tightened on reload")
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrGenerateCaptureAuthority(directory); err == nil {
		t.Fatal("incomplete CA was silently replaced")
	}
}
