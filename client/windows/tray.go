package main

import (
	_ "embed"

	"github.com/getlantern/systray"
)

//go:embed assets/tray_connected.ico
var iconConnected []byte

//go:embed assets/tray_disconnected.ico
var iconDisconnected []byte

//go:embed assets/tray_error.ico
var iconError []byte

type TrayState int

const (
	TrayDisconnected TrayState = iota
	TrayConnected
	TrayError
)

type Tray struct {
	onStarted    func() // called once after systray init (auto-show) and on "Open window" click
	onConnect    func()
	onDisconnect func()
	onQuit       func()
	mConnect     *systray.MenuItem
	mDisconnect  *systray.MenuItem
}

func NewTray(onStarted, onConnect, onDisconnect, onQuit func()) *Tray {
	return &Tray{
		onStarted:    onStarted,
		onConnect:    onConnect,
		onDisconnect: onDisconnect,
		onQuit:       onQuit,
	}
}

// Run starts the systray event loop. Must be called on the main goroutine. Blocks until quit.
func (t *Tray) Run() {
	systray.Run(t.ready, t.onExit)
}

func (t *Tray) ready() {
	mOpen := systray.AddMenuItem("Open window", "Show status window")
	systray.AddSeparator()
	t.mConnect = systray.AddMenuItem("Connect", "Connect to TinTa")
	t.mDisconnect = systray.AddMenuItem("Disconnect", "Disconnect from TinTa")
	systray.AddSeparator()
	mQuit := systray.AddMenuItem("Exit", "Exit TinTa")

	// Apply initial state now that systray is fully initialised.
	t.SetState(TrayConnected)

	// Show the status window automatically on first launch.
	t.onStarted()

	go func() {
		for {
			select {
			case <-mOpen.ClickedCh:
				t.onStarted()
			case <-t.mConnect.ClickedCh:
				t.onConnect()
			case <-t.mDisconnect.ClickedCh:
				t.onDisconnect()
			case <-mQuit.ClickedCh:
				t.onQuit()
				return
			}
		}
	}()
}

func (t *Tray) onExit() {}

func (t *Tray) SetState(state TrayState) {
	switch state {
	case TrayConnected:
		systray.SetIcon(iconConnected)
		systray.SetTooltip("TinTa — Connected")
		t.mConnect.Hide()
		t.mDisconnect.Show()
	case TrayDisconnected:
		systray.SetIcon(iconDisconnected)
		systray.SetTooltip("TinTa — Disconnected")
		t.mConnect.Show()
		t.mDisconnect.Hide()
	case TrayError:
		systray.SetIcon(iconError)
		systray.SetTooltip("TinTa — Error (all endpoints unreachable)")
		t.mConnect.Show()
		t.mDisconnect.Hide()
	}
}
