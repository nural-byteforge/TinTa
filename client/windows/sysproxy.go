//go:build windows

package main

import (
	"fmt"

	"golang.org/x/sys/windows/registry"
)

const inetKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

type ProxySnapshot struct {
	Server  string
	Enabled bool
}

func GetSystemProxy() (ProxySnapshot, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, inetKey, registry.QUERY_VALUE)
	if err != nil {
		return ProxySnapshot{}, fmt.Errorf("open registry key: %w", err)
	}
	defer k.Close()

	server, _, _ := k.GetStringValue("ProxyServer")
	enabled, _, _ := k.GetIntegerValue("ProxyEnable")
	return ProxySnapshot{Server: server, Enabled: enabled != 0}, nil
}

func SetSystemProxy(server string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, inetKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open registry key: %w", err)
	}
	defer k.Close()
	if err := k.SetStringValue("ProxyServer", server); err != nil {
		return fmt.Errorf("set ProxyServer: %w", err)
	}
	return k.SetDWordValue("ProxyEnable", 1)
}

func RestoreSystemProxy(snap ProxySnapshot) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, inetKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open registry key: %w", err)
	}
	defer k.Close()
	if err := k.SetStringValue("ProxyServer", snap.Server); err != nil {
		return fmt.Errorf("restore ProxyServer: %w", err)
	}
	enabled := uint32(0)
	if snap.Enabled {
		enabled = 1
	}
	return k.SetDWordValue("ProxyEnable", enabled)
}
