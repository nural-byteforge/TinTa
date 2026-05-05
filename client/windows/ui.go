package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"runtime"
	"sync"

	webview "github.com/jchv/go-webview2"
)

//go:embed ui
var uiFiles embed.FS

type StatusResponse struct {
	Connected bool           `json:"connected"`
	Endpoints []EndpointInfo `json:"endpoints"`
}

type StatusServer struct {
	em       *EndpointManager
	server   *http.Server
	port     int
	showCh   chan struct{}
	stopOnce sync.Once
}

func NewStatusServer(em *EndpointManager) *StatusServer {
	return &StatusServer{em: em, showCh: make(chan struct{}, 1)}
}

func (s *StatusServer) Start() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("status server listen: %w", err)
	}
	s.port = ln.Addr().(*net.TCPAddr).Port

	// Strip the "ui/" prefix so the file server serves / → index.html, /style.css, etc.
	sub, err := fs.Sub(uiFiles, "ui")
	if err != nil {
		return 0, fmt.Errorf("ui fs: %w", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/status", s.serveStatus)
	mux.Handle("/", http.FileServer(http.FS(sub)))
	s.server = &http.Server{Handler: mux}
	go s.server.Serve(ln)
	return s.port, nil
}

func (s *StatusServer) serveStatus(w http.ResponseWriter, r *http.Request) {
	connected, infos := s.em.Snapshot()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(StatusResponse{Connected: connected, Endpoints: infos})
}

func (s *StatusServer) ShowWindow() {
	select {
	case s.showCh <- struct{}{}:
	default:
	}
}

// RunWindowLoop blocks, opening a WebView2 window each time ShowWindow is called.
func (s *StatusServer) RunWindowLoop() {
	for range s.showCh {
		s.openWindow()
	}
}

func (s *StatusServer) openWindow() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w := webview.NewWithOptions(webview.WebViewOptions{Debug: false})
	if w == nil {
		log.Println("webview2: failed to create window (WebView2 runtime not installed?)")
		return
	}
	defer w.Destroy()
	w.SetTitle("TinTa")
	w.SetSize(360, 300, webview.HintFixed)
	w.Navigate(fmt.Sprintf("http://127.0.0.1:%d/", s.port))
	w.Run()
}

func (s *StatusServer) Stop() {
	s.stopOnce.Do(func() {
		if s.server != nil {
			s.server.Close()
		}
		close(s.showCh)
	})
}
