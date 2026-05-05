package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
)

type HTTPProxy struct {
	em      *EndpointManager
	mitm    *MITMCertProvider
	authKey string
}

func NewHTTPProxy(em *EndpointManager, mitm *MITMCertProvider, authKey string) *HTTPProxy {
	return &HTTPProxy{em: em, mitm: mitm, authKey: authKey}
}

func (p *HTTPProxy) Serve(ln net.Listener) {
	srv := &http.Server{Handler: p}
	srv.Serve(ln)
}

func (p *HTTPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handlePlainHTTP(w, r)
}

func (p *HTTPProxy) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	targetURL := r.URL.String()
	if !strings.HasPrefix(targetURL, "http") {
		targetURL = "http://" + r.Host + r.RequestURI
	}

	req, err := BuildTintaRequest(p.authKey, r, targetURL)
	if err != nil {
		http.Error(w, fmt.Sprintf("build request: %v", err), http.StatusInternalServerError)
		return
	}

	resp, err := p.em.Send(context.Background(), req)
	if err != nil {
		http.Error(w, fmt.Sprintf("relay error: %v", err), http.StatusBadGateway)
		return
	}

	if err := WriteTintaResponse(w, resp); err != nil {
		log.Printf("write response: %v", err)
	}
}

func (p *HTTPProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host := r.Host

	// Reply 200 to establish the tunnel
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack not supported", http.StatusInternalServerError)
		return
	}
	conn, _, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, fmt.Sprintf("hijack: %v", err), http.StatusInternalServerError)
		return
	}
	conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))

	// TLS-terminate the connection
	tlsCfg, err := p.mitm.TLSConfigForHost(hostWithoutPort(host))
	if err != nil {
		conn.Close()
		return
	}
	tlsConn := tls.Server(conn, tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		tlsConn.Close()
		return
	}
	defer tlsConn.Close()

	// Read the decrypted HTTP request
	br := bufio.NewReader(tlsConn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	targetURL := "https://" + hostWithoutPort(host) + req.RequestURI

	tReq, err := BuildTintaRequest(p.authKey, req, targetURL)
	if err != nil {
		return
	}

	tResp, err := p.em.Send(context.Background(), tReq)
	if err != nil {
		tlsConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}

	// Write HTTP response back over the MITM TLS connection
	rw := newConnResponseWriter(tlsConn)
	WriteTintaResponse(rw, tResp)
	rw.flush()
}

func hostWithoutPort(host string) string {
	h, _, err := net.SplitHostPort(host)
	if err != nil {
		return host
	}
	return h
}

// connResponseWriter wraps a net.Conn as http.ResponseWriter for writing responses back to the browser.
type connResponseWriter struct {
	conn   io.Writer
	header http.Header
	status int
	buf    []byte
}

func newConnResponseWriter(conn io.Writer) *connResponseWriter {
	return &connResponseWriter{conn: conn, header: make(http.Header), status: 200}
}

func (c *connResponseWriter) Header() http.Header      { return c.header }
func (c *connResponseWriter) WriteHeader(code int)     { c.status = code }
func (c *connResponseWriter) Write(b []byte) (int, error) {
	c.buf = append(c.buf, b...)
	return len(b), nil
}
func (c *connResponseWriter) flush() {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("HTTP/1.1 %d %s\r\n", c.status, http.StatusText(c.status)))
	for k, v := range c.header {
		sb.WriteString(k + ": " + strings.Join(v, ", ") + "\r\n")
	}
	if len(c.buf) > 0 {
		sb.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(c.buf)))
	}
	sb.WriteString("\r\n")
	c.conn.Write([]byte(sb.String()))
	if len(c.buf) > 0 {
		c.conn.Write(c.buf)
	}
}
