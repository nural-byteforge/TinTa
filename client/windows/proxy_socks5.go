package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"time"
)

type SOCKS5Proxy struct {
	em      *EndpointManager
	mitm    *MITMCertProvider
	authKey string
}

func NewSOCKS5Proxy(em *EndpointManager, mitm *MITMCertProvider, authKey string) *SOCKS5Proxy {
	return &SOCKS5Proxy{em: em, mitm: mitm, authKey: authKey}
}

func (p *SOCKS5Proxy) Serve(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("socks5 accept: %v", err)
			return
		}
		go p.handleConn(conn)
	}
}

func (p *SOCKS5Proxy) handleConn(conn net.Conn) {
	defer conn.Close()
	host, port, err := socks5Handshake(conn)
	if err != nil {
		log.Printf("socks5 handshake: %v", err)
		return
	}

	addr := fmt.Sprintf("%s:%d", host, port)
	// Reply success: VER=5 REP=0 RSV=0 ATYP=1 BND.ADDR=0.0.0.0 BND.PORT=0
	conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})

	// Peek first byte to detect TLS ClientHello.
	// br wraps conn; passing br directly (not MultiReader) is correct because
	// bufio.Reader drains its buffer first then falls through to conn.
	br := bufio.NewReader(conn)
	firstByte, err := br.Peek(1)
	if err != nil {
		return
	}

	if firstByte[0] == 0x16 {
		p.handleTLS(br, conn, host)
	} else {
		p.handlePlainHTTP(br, conn, addr)
	}
}

func (p *SOCKS5Proxy) handleTLS(br *bufio.Reader, conn net.Conn, host string) {
	tlsCfg, err := p.mitm.TLSConfigForHost(host)
	if err != nil {
		return
	}
	// br has buffered some bytes from conn; rwc reads from br first, then conn.
	// conn ownership stays with handleConn, so Close() on rwc is a no-op.
	rwc := &readWriteCloser{r: br, w: conn}
	tlsConn := tls.Server(rwc, tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	req, err := http.ReadRequest(bufio.NewReader(tlsConn))
	if err != nil {
		return
	}
	targetURL := "https://" + host + req.RequestURI

	tReq, err := BuildTintaRequest(p.authKey, req, targetURL)
	if err != nil {
		return
	}
	tResp, err := p.em.Send(context.Background(), tReq)
	if err != nil {
		return
	}
	rw := newConnResponseWriter(tlsConn)
	WriteTintaResponse(rw, tResp)
	rw.flush()
}

func (p *SOCKS5Proxy) handlePlainHTTP(r io.Reader, w net.Conn, addr string) {
	req, err := http.ReadRequest(bufio.NewReader(r))
	if err != nil {
		return
	}
	targetURL := "http://" + addr + req.RequestURI

	tReq, err := BuildTintaRequest(p.authKey, req, targetURL)
	if err != nil {
		return
	}
	tResp, err := p.em.Send(context.Background(), tReq)
	if err != nil {
		return
	}
	rw := newConnResponseWriter(w)
	WriteTintaResponse(rw, tResp)
	rw.flush()
}

// socks5Handshake performs SOCKS5 auth negotiation and CONNECT request.
// Returns the target host and port.
func socks5Handshake(conn net.Conn) (string, int, error) {
	buf := make([]byte, 256)

	// Greeting
	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return "", 0, fmt.Errorf("read greeting: %w", err)
	}
	if buf[0] != 0x05 {
		return "", 0, fmt.Errorf("not SOCKS5")
	}
	nmethods := int(buf[1])
	if _, err := io.ReadFull(conn, buf[:nmethods]); err != nil {
		return "", 0, fmt.Errorf("read methods: %w", err)
	}
	conn.Write([]byte{0x05, 0x00}) // select no-auth

	// Request
	if _, err := io.ReadFull(conn, buf[:4]); err != nil {
		return "", 0, fmt.Errorf("read request: %w", err)
	}
	if buf[1] != 0x01 {
		conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return "", 0, fmt.Errorf("only CONNECT (0x01) supported, got 0x%02x", buf[1])
	}

	var host string
	switch buf[3] {
	case 0x01: // IPv4
		if _, err := io.ReadFull(conn, buf[:4]); err != nil {
			return "", 0, err
		}
		host = net.IP(buf[:4]).String()
	case 0x03: // Domain name
		if _, err := io.ReadFull(conn, buf[:1]); err != nil {
			return "", 0, err
		}
		n := int(buf[0])
		if _, err := io.ReadFull(conn, buf[:n]); err != nil {
			return "", 0, err
		}
		host = string(buf[:n])
	case 0x04: // IPv6
		if _, err := io.ReadFull(conn, buf[:16]); err != nil {
			return "", 0, err
		}
		host = net.IP(buf[:16]).String()
	default:
		return "", 0, fmt.Errorf("unknown address type 0x%02x", buf[3])
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return "", 0, err
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))
	return host, port, nil
}

// readWriteCloser wraps separate r/w streams as a net.Conn (needed for tls.Server).
type readWriteCloser struct {
	r io.Reader
	w io.Writer
}

func (c *readWriteCloser) Read(b []byte) (int, error)         { return c.r.Read(b) }
func (c *readWriteCloser) Write(b []byte) (int, error)        { return c.w.Write(b) }
// Close is intentionally a no-op: conn ownership stays with handleConn.
func (c *readWriteCloser) Close() error { return nil }
func (c *readWriteCloser) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *readWriteCloser) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *readWriteCloser) SetDeadline(t time.Time) error      { return nil }
func (c *readWriteCloser) SetReadDeadline(t time.Time) error  { return nil }
func (c *readWriteCloser) SetWriteDeadline(t time.Time) error { return nil }
