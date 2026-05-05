package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type Config struct {
	AuthKey         string   `json:"auth_key"`
	Endpoints       []string `json:"endpoints"`
	HTTPPort        int      `json:"http_port"`
	SOCKS5Port      int      `json:"socks5_port"`
	SetSystemProxy  bool     `json:"set_system_proxy"`
	HedgeDelayMs    int      `json:"hedge_delay_ms"`
	RetestIntervalS int      `json:"retest_interval_s"`
	RequestTimeoutS int      `json:"request_timeout_s"`
}

func DefaultConfig() Config {
	return Config{
		HTTPPort:        8080,
		SOCKS5Port:      1080,
		SetSystemProxy:  true,
		HedgeDelayMs:    4000,
		RetestIntervalS: 300,
		RequestTimeoutS: 25,
	}
}

func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config: %w", err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config: %w", err)
	}
	if cfg.AuthKey == "" {
		return cfg, fmt.Errorf("auth_key is required")
	}
	if len(cfg.Endpoints) == 0 {
		return cfg, fmt.Errorf("at least one endpoint is required")
	}
	if cfg.HTTPPort <= 0 || cfg.HTTPPort > 65535 {
		return cfg, fmt.Errorf("http_port must be 1-65535, got %d", cfg.HTTPPort)
	}
	if cfg.SOCKS5Port <= 0 || cfg.SOCKS5Port > 65535 {
		return cfg, fmt.Errorf("socks5_port must be 1-65535, got %d", cfg.SOCKS5Port)
	}
	if cfg.RequestTimeoutS <= 0 {
		return cfg, fmt.Errorf("request_timeout_s must be > 0, got %d", cfg.RequestTimeoutS)
	}
	return cfg, nil
}

func ConfigPath() string {
	exe, err := os.Executable()
	if err != nil {
		return "config.json"
	}
	return filepath.Join(filepath.Dir(exe), "config.json")
}
