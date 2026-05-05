package main

import (
	"net"
	"net/url"
)

var privateRanges []*net.IPNet

func init() {
	cidrs := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
	}
	for _, cidr := range cidrs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			panic("invalid private CIDR: " + cidr + ": " + err.Error())
		}
		privateRanges = append(privateRanges, network)
	}
}

// isPrivateIP returns true if ipStr parses as an IP in a private/loopback range.
func isPrivateIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return true
	}
	for _, network := range privateRanges {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// isSSRFTarget returns true if rawURL should be blocked.
// Blocks: malformed URLs, empty URLs, URLs whose host is a private IP.
// Hostnames (non-IP) are not resolved — DNS rebinding protection is Phase 2.
func isSSRFTarget(rawURL string) bool {
	if rawURL == "" {
		return true
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return true
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return true
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if ip == nil {
		// hostname, not an IP — allow (DNS rebinding protection is Phase 2)
		return false
	}
	return isPrivateIP(host)
}
