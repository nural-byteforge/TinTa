package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
)

func appDataDir() string {
	dir, err := os.UserConfigDir() // returns %APPDATA% on Windows
	if err != nil {
		return "."
	}
	return filepath.Join(dir, "TinTa")
}

func main() {
	// Load config
	cfg, err := LoadConfig(ConfigPath())
	if err != nil {
		log.Fatalf("config error: %v\nExpected config.json alongside tinta-client.exe", err)
	}

	// Load or generate CA cert
	caDir := appDataDir()
	mitmProvider, certPEM, err := LoadOrGenerateCA(caDir)
	if err != nil {
		log.Fatalf("CA cert setup: %v", err)
	}

	// Install CA cert into Windows cert store (idempotent)
	installed, err := IsCACertInstalled(certPEM)
	if err != nil || !installed {
		fmt.Println("Installing TinTa CA certificate into Windows user trust store...")
		fmt.Println("You may see a Windows security dialog — click Yes to trust TinTa's local CA.")
		if err := InstallCACert(certPEM); err != nil {
			log.Printf("WARNING: could not install CA cert: %v", err)
			log.Println("HTTPS interception will not work until the cert is trusted.")
		}
	}

	// Save current system proxy to restore on exit
	origProxy, err := GetSystemProxy()
	if err != nil {
		log.Printf("WARNING: could not read current system proxy: %v", err)
	}

	// Set Windows system proxy to ourselves
	if cfg.SetSystemProxy {
		if err := SetSystemProxy(fmt.Sprintf("127.0.0.1:%d", cfg.HTTPPort)); err != nil {
			log.Printf("WARNING: could not set system proxy: %v", err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())

	// Endpoint manager
	em := NewEndpointManager(cfg.Endpoints, cfg)
	em.StartRetest(ctx)

	// Status server
	statusSrv := NewStatusServer(em)
	statusPort, err := statusSrv.Start()
	if err != nil {
		log.Fatalf("status server: %v", err)
	}
	log.Printf("Status API listening on http://127.0.0.1:%d/", statusPort)

	// HTTP proxy
	httpProxy := NewHTTPProxy(em, mitmProvider, cfg.AuthKey)
	go func() {
		addr := fmt.Sprintf("127.0.0.1:%d", cfg.HTTPPort)
		ln, err := listenTCP(addr)
		if err != nil {
			log.Fatalf("HTTP proxy listen %s: %v", addr, err)
		}
		log.Printf("HTTP proxy listening on %s", addr)
		httpProxy.Serve(ln)
	}()

	// SOCKS5 proxy
	socks5Proxy := NewSOCKS5Proxy(em, mitmProvider, cfg.AuthKey)
	go func() {
		addr := fmt.Sprintf("127.0.0.1:%d", cfg.SOCKS5Port)
		ln, err := listenTCP(addr)
		if err != nil {
			log.Fatalf("SOCKS5 proxy listen %s: %v", addr, err)
		}
		log.Printf("SOCKS5 proxy listening on %s", addr)
		socks5Proxy.Serve(ln)
	}()

	// Clean up on signal or quit
	shutdown := func() {
		cancel()
		statusSrv.Stop()
		if cfg.SetSystemProxy {
			if err := RestoreSystemProxy(origProxy); err != nil {
				log.Printf("restore proxy: %v", err)
			}
		}
		os.Exit(0)
	}

	// Handle OS signals (Ctrl+C during development)
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		shutdown()
	}()

	// WebView2 window loop (blocks when window is open)
	go statusSrv.RunWindowLoop()

	// Tray (blocks main goroutine — must be last)
	var tray *Tray
	tray = NewTray(
		func() { statusSrv.ShowWindow() },
		func() {
			if err := SetSystemProxy(fmt.Sprintf("127.0.0.1:%d", cfg.HTTPPort)); err != nil {
				log.Printf("connect: %v", err)
			}
			tray.SetState(TrayConnected)
		},
		func() {
			if err := RestoreSystemProxy(origProxy); err != nil {
				log.Printf("disconnect: %v", err)
			}
			tray.SetState(TrayDisconnected)
		},
		shutdown,
	)
	tray.Run() // blocks; initial state set inside onReady()
}

func listenTCP(addr string) (net.Listener, error) {
	return net.Listen("tcp", addr)
}
