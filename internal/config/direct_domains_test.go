package config

import (
	"strings"
	"testing"
)

func TestNormalizeDirectDomains(t *testing.T) {
	got, err := NormalizeDirectDomains([]string{
		" IOSAPPS.itunes.apple.com ", "*.cdn.example.com", "https://dl.example.org/path?x=1",
		"host.example.net:443", "iosapps.itunes.apple.com", "", "  ",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "iosapps.itunes.apple.com,cdn.example.com,dl.example.org,host.example.net"
	if strings.Join(got, ",") != want {
		t.Fatalf("got %q, want %q", strings.Join(got, ","), want)
	}
	for _, bad := range []string{"com", "1.2.3.4", "a b.com", "-x.com", "exa_mple.com", "*"} {
		if _, err := NormalizeDirectDomains([]string{bad}); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
	many := make([]string, MaxDirectDomains+1)
	for i := range many {
		many[i] = "d" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".example.com"
	}
	if _, err := NormalizeDirectDomains(many); err == nil {
		t.Error("a list over the cap must be refused")
	}
}
