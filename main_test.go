package main

import "testing"

func TestMeshURLProfiles(t *testing.T) {
	tests := []struct {
		name string
		url  string
		mode bool
		ok   bool
	}{
		{"stand loopback", "https://127.0.0.1:23791", false, true},
		{"stand rejects pilot address", "https://10.42.0.11:23791", false, false},
		{"pilot private address", "https://10.42.0.11:23791", true, true},
		{"pilot rejects public address", "https://203.0.113.20:23791", true, false},
		{"pilot rejects wildcard", "https://0.0.0.0:23791", true, false},
		{"pilot rejects plaintext", "http://10.42.0.11:23791", true, false},
		{"pilot rejects zero port", "https://10.42.0.11:0", true, false},
		{"pilot rejects query", "https://10.42.0.11:23791?mode=other", true, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := meshURL(test.url, "https", test.mode)
			if (err == nil) != test.ok {
				t.Fatalf("meshURL(%q) error = %v, want accepted = %t", test.url, err, test.ok)
			}
		})
	}
}
