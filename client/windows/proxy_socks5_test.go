package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func startSOCKS5Proxy(t *testing.T, em *EndpointManager, mitm *MITMCertProvider) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy := NewSOCKS5Proxy(em, mitm, "testkey")
	go proxy.Serve(ln)
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func TestSOCKS5Handshake_NoAuth(t *testing.T) {
	gas := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(TintaResponse{S: 200, H: map[string]string{}, B: "aGVsbG8="})
	}))
	defer gas.Close()

	cfg := DefaultConfig()
	cfg.RequestTimeoutS = 5
	em := NewEndpointManager([]string{gas.URL}, cfg)
	_, caCert, _, _, _ := GenerateCA()
	proxyAddr := startSOCKS5Proxy(t, em, NewMITMCertProvider(nil, caCert))

	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// SOCKS5 greeting: version=5, nmethods=1, method=0 (no auth)
	conn.Write([]byte{0x05, 0x01, 0x00})
	buf := make([]byte, 2)
	conn.Read(buf)
	if buf[0] != 0x05 || buf[1] != 0x00 {
		t.Fatalf("handshake reply: got %v want [5 0]", buf)
	}

	// CONNECT to example.com:80 using DOMAINNAME (atyp=3)
	host := "example.com"
	conn.Write([]byte{
		0x05, 0x01, 0x00, 0x03,
		byte(len(host)),
	})
	conn.Write([]byte(host))
	conn.Write([]byte{0x00, 0x50}) // port 80

	reply := make([]byte, 10)
	conn.Read(reply)
	if reply[1] != 0x00 {
		t.Fatalf("CONNECT reply REP: got %d want 0 (success)", reply[1])
	}
}
