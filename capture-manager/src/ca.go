package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const caBits = 3072

type certificateAuthority struct {
	certificate *x509.Certificate
	privateKey  *rsa.PrivateKey
	pool        *x509.CertPool

	mu    sync.Mutex
	leafs map[string]*tlsCertificate
}

type tlsCertificate struct {
	certificate *x509.Certificate
	privateKey  *ecdsa.PrivateKey
	expires     time.Time
}

func newCertificateAuthority(certPath, keyPath string) (*certificateAuthority, error) {
	certificatePEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	certificateBlock, _ := pem.Decode(certificatePEM)
	keyBlock, _ := pem.Decode(keyPEM)
	if certificateBlock == nil || keyBlock == nil {
		return nil, errors.New("invalid capture CA files")
	}
	certificate, err := x509.ParseCertificate(certificateBlock.Bytes)
	if err != nil || !certificate.IsCA || time.Now().After(certificate.NotAfter) {
		return nil, errors.New("invalid capture CA certificate")
	}
	privateKey, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, errors.New("invalid capture CA key")
	}
	publicKey, ok := certificate.PublicKey.(*rsa.PublicKey)
	if !ok || publicKey.N.Cmp(privateKey.N) != 0 || publicKey.E != privateKey.E {
		return nil, errors.New("capture CA key does not match certificate")
	}
	pool := x509.NewCertPool()
	pool.AddCert(certificate)
	return &certificateAuthority{certificate: certificate, privateKey: privateKey, pool: pool,
		leafs: map[string]*tlsCertificate{}}, nil
}

func generateCaptureAuthority(directory string) error {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return err
	}
	privateKey, err := rsa.GenerateKey(rand.Reader, caBits)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Capture Manager Local CA"},
		NotBefore:             time.Now().Add(-time.Hour).UTC(),
		NotAfter:              time.Now().AddDate(10, 0, 0).UTC(),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certPath := filepath.Join(directory, "ca.pem")
	keyPath := filepath.Join(directory, "ca.key")
	if err := writeFileAtomic(certPath, certPEM, 0644); err != nil {
		return err
	}
	if err := writeFileAtomic(keyPath, keyPEM, 0600); err != nil {
		os.Remove(certPath)
		return err
	}
	return nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, ".capture-manager-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	if err := file.Chmod(mode); err != nil {
		file.Close()
		return err
	}
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(temporary, path)
	}
	return err
}

func loadOrGenerateCaptureAuthority(directory string) (*certificateAuthority, error) {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return nil, err
	}
	certPath := filepath.Join(directory, "ca.pem")
	keyPath := filepath.Join(directory, "ca.key")
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	if errors.Is(certErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist) {
		if err := generateCaptureAuthority(directory); err != nil {
			return nil, err
		}
	} else if certErr != nil || keyErr != nil {
		if certErr != nil && !errors.Is(certErr, os.ErrNotExist) {
			return nil, certErr
		}
		if keyErr != nil && !errors.Is(keyErr, os.ErrNotExist) {
			return nil, keyErr
		}
		return nil, errors.New("capture CA is incomplete; refusing to replace an existing key")
	}
	if err := os.Chmod(keyPath, 0600); err != nil {
		return nil, err
	}
	if err := os.Chmod(certPath, 0644); err != nil {
		return nil, err
	}
	return newCertificateAuthority(certPath, keyPath)
}

func (authority *certificateAuthority) certificateFor(host string) (*tls.Certificate, error) {
	if len(host) == 0 || len(host) > 253 {
		return nil, errors.New("invalid TLS host")
	}
	authority.mu.Lock()
	defer authority.mu.Unlock()
	if found := authority.leafs[host]; found != nil && time.Now().Before(found.expires.Add(-24*time.Hour)) {
		return &tls.Certificate{Certificate: [][]byte{found.certificate.Raw}, PrivateKey: found.privateKey}, nil
	}
	if len(authority.leafs) >= 256 {
		for name, leaf := range authority.leafs {
			if time.Now().After(leaf.expires) {
				delete(authority.leafs, name)
			}
		}
		if len(authority.leafs) >= 256 {
			authority.leafs = map[string]*tlsCertificate{}
		}
	}
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour).UTC(),
		NotAfter:     time.Now().AddDate(0, 0, 30).UTC(),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, authority.certificate, &privateKey.PublicKey, authority.privateKey)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	authority.leafs[host] = &tlsCertificate{certificate: parsed, privateKey: privateKey, expires: parsed.NotAfter}
	return &tls.Certificate{Certificate: [][]byte{parsed.Raw}, PrivateKey: privateKey}, nil
}
