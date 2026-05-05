//go:build windows

package main

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
)

func InstallCACert(certPEM []byte) error {
	f, err := os.CreateTemp("", "tinta-ca-*.crt")
	if err != nil {
		return fmt.Errorf("create temp cert file: %w", err)
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(certPEM); err != nil {
		f.Close()
		return fmt.Errorf("write temp cert: %w", err)
	}
	f.Close()

	out, err := exec.Command("certutil", "-addstore", "-user", "Root", f.Name()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("certutil install: %w\n%s", err, out)
	}
	return nil
}

func RemoveCACert(certPEM []byte) error {
	thumbprint, err := certThumbprint(certPEM)
	if err != nil {
		return err
	}
	out, err := exec.Command("certutil", "-delstore", "-user", "Root", thumbprint).CombinedOutput()
	if err != nil {
		return fmt.Errorf("certutil remove: %w\n%s", err, out)
	}
	return nil
}

func IsCACertInstalled(certPEM []byte) (bool, error) {
	thumbprint, err := certThumbprint(certPEM)
	if err != nil {
		return false, err
	}
	out, err := exec.Command("certutil", "-store", "-user", "Root", thumbprint).CombinedOutput()
	if err != nil {
		return false, nil // not found
	}
	return len(out) > 0, nil
}

func certThumbprint(certPEM []byte) (string, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", fmt.Errorf("invalid PEM data")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("parse cert: %w", err)
	}
	fp := sha1.Sum(cert.Raw)
	return fmt.Sprintf("%X", fp), nil
}
