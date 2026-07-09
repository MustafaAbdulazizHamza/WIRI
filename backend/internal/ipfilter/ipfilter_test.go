package ipfilter

import "testing"

func TestIsExternal(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		// RFC1918 private ranges — must be excluded.
		{"10.0.0.1", false},
		{"10.255.255.255", false},
		{"172.16.0.1", false},
		{"172.31.255.255", false},
		{"192.168.0.1", false},
		{"192.168.1.100", false},
		// Loopback.
		{"127.0.0.1", false},
		{"127.10.0.1", false},
		{"::1", false},
		// Other non-routable.
		{"0.0.0.0", false},
		{"169.254.0.1", false}, // link-local
		{"224.0.0.1", false},   // multicast
		{"not-an-ip", false},
		{"", false},
		// Public — must be kept.
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"45.83.122.9", true},
		{"2606:4700:4700::1111", true},
	}
	for _, c := range cases {
		if got := IsExternal(c.ip); got != c.want {
			t.Errorf("IsExternal(%q) = %v, want %v", c.ip, got, c.want)
		}
	}
}

func TestFilterExternalDedup(t *testing.T) {
	in := []string{"8.8.8.8", "10.0.0.1", "8.8.8.8", "192.168.1.1", "1.1.1.1"}
	got := FilterExternal(in)
	want := []string{"8.8.8.8", "1.1.1.1"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
