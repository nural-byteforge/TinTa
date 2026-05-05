package main

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"
)

func TestGenerateCA_ProducesValidCert(t *testing.T) {
	caKey, caCert, certPEM, keyPEM, err := GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	if caKey == nil {
		t.Error("caKey is nil")
	}
	if caCert == nil {
		t.Error("caCert is nil")
	}
	if len(certPEM) == 0 {
		t.Error("certPEM is empty")
	}
	if len(keyPEM) == 0 {
		t.Error("keyPEM is empty")
	}
	if !caCert.IsCA {
		t.Error("cert should be a CA cert")
	}
	if caCert.Subject.CommonName != "TinTa Local CA" {
		t.Errorf("CommonName: got %q", caCert.Subject.CommonName)
	}
}

func TestMITMCertProvider_LeafCert(t *testing.T) {
	caKey, caCert, _, _, err := GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	provider := NewMITMCertProvider(caKey, caCert)

	tlsCfg, err := provider.TLSConfigForHost("example.com")
	if err != nil {
		t.Fatalf("TLSConfigForHost: %v", err)
	}
	if tlsCfg == nil {
		t.Fatal("tlsConfig is nil")
	}

	// Get the leaf cert via GetCertificate
	cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "example.com"})
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	if cert == nil {
		t.Fatal("cert is nil")
	}

	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != "example.com" {
		t.Errorf("leaf CN: got %q want example.com", leaf.Subject.CommonName)
	}
	if time.Until(leaf.NotAfter) < 23*time.Hour {
		t.Errorf("leaf cert validity too short: expires %v", leaf.NotAfter)
	}
}

func TestMITMCertProvider_CachesLeafCert(t *testing.T) {
	caKey, caCert, _, _, err := GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	provider := NewMITMCertProvider(caKey, caCert)

	cfg1, err := provider.TLSConfigForHost("cache-test.com")
	if err != nil {
		t.Fatal(err)
	}
	cfg2, err := provider.TLSConfigForHost("cache-test.com")
	if err != nil {
		t.Fatal(err)
	}
	cert1, _ := cfg1.GetCertificate(&tls.ClientHelloInfo{ServerName: "cache-test.com"})
	cert2, _ := cfg2.GetCertificate(&tls.ClientHelloInfo{ServerName: "cache-test.com"})

	// Same cert object (from cache) — pointer equality
	if &cert1.Certificate[0][0] != &cert2.Certificate[0][0] {
		t.Error("expected cached cert (same pointer), got different cert")
	}
}

func TestLoadOrGenerateCA_CreatesOnFirstCall(t *testing.T) {
	dir := t.TempDir()
	provider, certPEM, err := LoadOrGenerateCA(dir)
	if err != nil {
		t.Fatalf("LoadOrGenerateCA: %v", err)
	}
	if provider == nil {
		t.Error("provider is nil")
	}
	if len(certPEM) == 0 {
		t.Error("certPEM is empty")
	}
}

func TestLoadOrGenerateCA_LoadsExistingOnSecondCall(t *testing.T) {
	dir := t.TempDir()
	_, certPEM1, err := LoadOrGenerateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, certPEM2, err := LoadOrGenerateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(certPEM1) != string(certPEM2) {
		t.Error("second call should load same cert as first")
	}
}
