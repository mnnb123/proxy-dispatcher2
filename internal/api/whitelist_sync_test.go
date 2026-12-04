package api

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"proxy-dispatcher/internal/config"
	"proxy-dispatcher/internal/security"
)

func TestParseWANIPs(t *testing.T) {
	body := `{"ips":["113.163.233.115","116.105.56.255"],"lines":[
	  {"line":"VNPT2","interface":"PPPoE-VNPT2","ip":"113.163.233.115","up":true},
	  {"line":"<b>Viettel</b>","ip":"116.105.56.255","up":true},
	  {"line":"Other","ip":"9.9.9.9"}]}`
	got := parseWANIPs([]byte(body))
	if len(got) != 2 || got["113.163.233.115"] != "VNPT2" || got["116.105.56.255"] != "bViettelb" {
		t.Fatalf("got %v", got)
	}
	if plain := parseWANIPs([]byte("1.2.3.4\n5.6.7.8\n")); len(plain) != 2 {
		t.Fatalf("plain text: got %v", plain)
	}
}

func TestDownloadWANIPsRefusesBadLists(t *testing.T) {
	body := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	body = `{"ips":["10.0.0.5","127.0.0.1","0.0.0.0"]}`
	if _, err := downloadWANIPs(context.Background(), srv.URL); err == nil {
		t.Fatal("a list with only private addresses must be refused")
	}
	body = `{"ips":["8.8.8.8","10.0.0.5"]}`
	ips, err := downloadWANIPs(context.Background(), srv.URL)
	if err != nil || len(ips) != 1 {
		t.Fatalf("got %v, %v; want only the public address", ips, err)
	}
	body = ""
	for i := 0; i <= wlSyncMax; i++ {
		body += fmt.Sprintf("8.8.8.%d\n", i+1)
	}
	if _, err := downloadWANIPs(context.Background(), srv.URL); err == nil {
		t.Fatal("a list over the cap must be refused")
	}
}

func TestWLSyncApply(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	wm, err := security.NewWhitelistManager(config.WhitelistConfig{Enabled: true, Entries: []config.WhitelistEntry{
		{IP: "116.105.56.255", Type: "single", Note: "by hand"},
		{IP: "203.0.113.0/24", Type: "cidr"},
	}}, logger)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	find := func(ip string) *config.WhitelistEntry {
		for _, e := range wm.GetEntries() {
			if e.IP == ip {
				return &e
			}
		}
		return nil
	}

	// First read: the new IP is added, the hand-made and CIDR-covered ones are not duplicated.
	added, changed := wlSyncApply(wm, map[string]string{"113.163.233.115": "VNPT2", "116.105.56.255": "Viettel", "203.0.113.9": ""}, now)
	if !changed || len(added) != 1 || added[0] != "113.163.233.115" {
		t.Fatalf("added=%v changed=%v", added, changed)
	}
	if e := find("113.163.233.115"); e == nil || !e.Auto || e.Note != "auto: VNPT2" || e.ExpiresAt != 0 {
		t.Fatalf("auto entry: %+v", e)
	}
	if ok, _ := wm.IsAllowed("113.163.233.115"); !ok {
		t.Fatal("the new IP must be allowed at once")
	}
	if len(wm.GetEntries()) != 3 {
		t.Fatalf("entries: %+v", wm.GetEntries())
	}

	// Same list again: nothing to do.
	if added, changed := wlSyncApply(wm, map[string]string{"113.163.233.115": "VNPT2", "116.105.56.255": ""}, now); changed || len(added) != 0 {
		t.Fatalf("second read changed something: added=%v", added)
	}

	// The site's IP changes: the new one is added, the old auto one gets a
	// deadline and still works meanwhile; the hand-made entry never expires.
	added, changed = wlSyncApply(wm, map[string]string{"113.163.200.1": "VNPT2"}, now)
	if !changed || len(added) != 1 || added[0] != "113.163.200.1" {
		t.Fatalf("after change: added=%v changed=%v", added, changed)
	}
	old := find("113.163.233.115")
	if old == nil || old.ExpiresAt != now.Add(wlSyncGrace).Unix() {
		t.Fatalf("old auto entry must expire after the grace period: %+v", old)
	}
	if ok, _ := wm.IsAllowed("113.163.233.115"); !ok {
		t.Fatal("the old IP must keep working during the grace period")
	}
	if e := find("116.105.56.255"); e == nil || e.ExpiresAt != 0 || e.Auto {
		t.Fatalf("hand-made entry was touched: %+v", e)
	}

	// The old IP comes back before the deadline: it is kept for good again.
	if _, changed = wlSyncApply(wm, map[string]string{"113.163.233.115": "VNPT2", "113.163.200.1": "VNPT2"}, now); !changed {
		t.Fatal("returning IP must clear its deadline")
	}
	if e := find("113.163.233.115"); e == nil || e.ExpiresAt != 0 {
		t.Fatalf("deadline not cleared: %+v", e)
	}
}
