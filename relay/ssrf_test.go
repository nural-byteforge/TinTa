package main

import "testing"

func TestIsPrivateIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"10.0.0.1", true},
		{"10.255.255.255", true},
		{"172.16.0.1", true},
		{"172.31.255.255", true},
		{"192.168.0.1", true},
		{"192.168.255.255", true},
		{"127.0.0.1", true},
		{"127.255.255.255", true},
		{"169.254.0.1", true},
		{"169.254.169.254", true},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"93.184.216.34", false},
		{"not-an-ip", true}, // unparseable = block
		{"::1", true},
		{"fc00::1", true},
		{"fe80::1", true},
		{"2001:db8::1", false}, // documentation range, public
	}
	for _, tc := range cases {
		t.Run(tc.ip, func(t *testing.T) {
			if got := isPrivateIP(tc.ip); got != tc.want {
				t.Errorf("isPrivateIP(%q) = %v, want %v", tc.ip, got, tc.want)
			}
		})
	}
}

func TestIsSSRFTarget(t *testing.T) {
	cases := []struct {
		rawURL string
		want   bool
	}{
		{"http://10.0.0.1/admin", true},
		{"https://192.168.1.1/", true},
		{"http://127.0.0.1:8080", true},
		{"http://169.254.169.254/latest/meta-data", true},
		{"https://example.com", false},
		{"https://google.com/path?q=1", false},
		{"https://93.184.216.34/", false},
		{"not-a-url", true},    // malformed = block
		{"", true},             // empty = block
		{"http://[::1]/admin", true},
		{"http://[fc00::1]/path", true},
	}
	for _, tc := range cases {
		t.Run(tc.rawURL, func(t *testing.T) {
			if got := isSSRFTarget(tc.rawURL); got != tc.want {
				t.Errorf("isSSRFTarget(%q) = %v, want %v", tc.rawURL, got, tc.want)
			}
		})
	}
}
