package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// GenerateCA generates a new CA key and self-signed certificate.
// Returns: caKey, caCert, certPEM, keyPEM, error
func GenerateCA() (crypto.PrivateKey, *x509.Certificate, []byte, []byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("generate CA key: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "TinTa Local CA", Organization: []string{"TinTa"}},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("create CA cert: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("parse CA cert: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return key, cert, certPEM, keyPEM, nil
}

// LoadOrGenerateCA loads CA from dir, or generates and saves a new one.
// Files: <dir>/ca.crt, <dir>/ca.key
// Returns: provider, certPEM (for cert store installation), error
func LoadOrGenerateCA(dir string) (*MITMCertProvider, []byte, error) {
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)

	if certErr == nil && keyErr == nil {
		certBlock, _ := pem.Decode(certPEM)
		keyBlock, _ := pem.Decode(keyPEM)
		if certBlock != nil && keyBlock != nil {
			cert, err := x509.ParseCertificate(certBlock.Bytes)
			if err == nil {
				key, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
				if err == nil {
					return NewMITMCertProvider(key, cert), certPEM, nil
				}
			}
		}
	}

	// Generate new CA
	caKey, caCert, newCertPEM, newKeyPEM, err := GenerateCA()
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, nil, fmt.Errorf("create CA dir: %w", err)
	}
	if err := os.WriteFile(certPath, newCertPEM, 0600); err != nil {
		return nil, nil, fmt.Errorf("write ca.crt: %w", err)
	}
	if err := os.WriteFile(keyPath, newKeyPEM, 0600); err != nil {
		return nil, nil, fmt.Errorf("write ca.key: %w", err)
	}
	return NewMITMCertProvider(caKey, caCert), newCertPEM, nil
}

// MITMCertProvider generates and caches per-host TLS leaf certificates signed by the CA.
type MITMCertProvider struct {
	caKey  crypto.PrivateKey
	caCert *x509.Certificate
	cache  sync.Map // map[string]*tls.Certificate
}

func NewMITMCertProvider(caKey crypto.PrivateKey, caCert *x509.Certificate) *MITMCertProvider {
	return &MITMCertProvider{caKey: caKey, caCert: caCert}
}

// TLSConfigForHost returns a *tls.Config whose GetCertificate callback serves a
// CA-signed leaf cert for the given host (using the cache).
func (p *MITMCertProvider) TLSConfigForHost(host string) (*tls.Config, error) {
	return &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return p.certForHost(hello.ServerName)
		},
	}, nil
}

func (p *MITMCertProvider) certForHost(host string) (*tls.Certificate, error) {
	if v, ok := p.cache.Load(host); ok {
		cert := v.(*tls.Certificate)
		// Invalidate if expiring within 1 hour
		leaf, _ := x509.ParseCertificate(cert.Certificate[0])
		if leaf != nil && time.Until(leaf.NotAfter) > time.Hour {
			return cert, nil
		}
		p.cache.Delete(host)
	}

	cert, err := p.generateLeafCert(host)
	if err != nil {
		return nil, err
	}
	p.cache.Store(host, cert)
	return cert, nil
}

func (p *MITMCertProvider) generateLeafCert(host string) (*tls.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key for %s: %w", host, err)
	}

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{host},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		return nil, fmt.Errorf("sign leaf cert for %s: %w", host, err)
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}
	return tlsCert, nil
}
