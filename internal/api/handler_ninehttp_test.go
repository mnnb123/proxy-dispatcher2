package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"proxy-dispatcher/internal/config"
)

func TestNineHTTPURL(t *testing.T) {
	c := config.NineHTTPConfig{}
	if err := nhNormalize(&c); err != nil {
		t.Fatal(err)
	}
	if got, want := nhURL(c), "https://global.9http.com/gen?plan_name=data&format=txt&count=1&split=rn"; got != want {
		t.Fatalf("default link:\n got %s\nwant %s", got, want)
	}
	c = config.NineHTTPConfig{BaseURL: "https://global.9http.com/gen?count=9&x=1", Geo: "US", TTL: "10", Count: 3, StartPort: 10000}
	if err := nhNormalize(&c); err != nil {
		t.Fatal(err)
	}
	if got, want := nhURL(c), "https://global.9http.com/gen?plan_name=data&geo=US&ttl=10&format=txt&startport=10000&count=3&split=rn"; got != want {
		t.Fatalf("full link:\n got %s\nwant %s", got, want)
	}
	for _, bad := range []config.NineHTTPConfig{
		{StartPort: 9999}, {StartPort: 30000}, {StartPort: 29999, Count: 2},
		{Count: -1}, {ProxyType: "ftp"}, {BaseURL: "file:///etc/passwd"},
	} {
		if err := nhNormalize(&bad); err == nil {
			t.Errorf("%+v must be refused", bad)
		}
	}
}

func TestNineHTTPParse(t *testing.T) {
	got, err := nhParse([]byte("gw.9http.com:10000\r\ngw.9http.com:10001\r\ngw.9http.com:10000\r\n"), "http")
	if err != nil || len(got) != 2 || got[1].Port != 10001 || got[0].Type != "http" {
		t.Fatalf("text list: %v, %v", got, err)
	}
	got, err = nhParse([]byte("1.2.3.4:8000:user-a:pw"), "socks5")
	if err != nil || len(got) != 1 || got[0].User != "user-a" || got[0].Pass != "pw" || got[0].Type != "socks5" {
		t.Fatalf("list with login: %v, %v", got, err)
	}
	_, err = nhParse([]byte(`{"code":403,"msg":"IP 1.2.3.4 not in whitelist","data":null}`), "http")
	if err == nil || !strings.Contains(err.Error(), "not in whitelist") {
		t.Fatalf("the provider's error must be reported, got %v", err)
	}
	got, err = nhParse([]byte(`{"code":200,"data":["gw:10000",{"ip":"gw","port":10001,"username":"u","password":"p"}]}`), "http")
	if err != nil || len(got) != 2 || got[1].User != "u" || got[1].Port != 10001 {
		t.Fatalf("json list: %v, %v", got, err)
	}
	if _, err = nhParse([]byte("<html>oops</html>"), "http"); err == nil {
		t.Fatal("an answer with no proxy must be an error")
	}
}

func TestNineHTTPFetchIntoGroup(t *testing.T) {
	var lastQuery string
	body := "gw.9http.com:10000\r\ngw.9http.com:10001\r\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastQuery = r.URL.RawQuery
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()

	s := &Server{
		cfgPath: filepath.Join(t.TempDir(), "config.json"),
		cfgMu:   &sync.RWMutex{},
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		cfg: &config.AppConfig{
			PortMappings: []config.PortMapping{{GroupName: "g", PortStart: 40000, PortEnd: 40003}},
			ProxyGroups: []config.ProxyGroup{{Name: "g", Proxies: []config.ProxyEntry{
				{Host: "old", Port: 1, Type: "http", Status: "unknown"},
			}}},
		},
	}
	call := func(payload string) (int, map[string]interface{}) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/groups/g/9http", strings.NewReader(payload))
		req.SetPathValue("name", "g")
		rec := httptest.NewRecorder()
		s.handleNineHTTPFetch(rec, req)
		var out map[string]interface{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	hosts := func() string {
		var b []string
		for _, p := range s.cfg.ProxyGroups[0].Proxies {
			b = append(b, p.Host+":"+jsonText(p.Port))
		}
		return strings.Join(b, ",")
	}

	// Append: the new proxies take the ports after the current list.
	code, out := call(`{"mode":"append","base_url":"` + srv.URL + `","count":2,"start_port":10000,"geo":"US"}`)
	if code != http.StatusOK || out["count"] != float64(2) {
		t.Fatalf("append: %d %v", code, out)
	}
	if lastQuery != "plan_name=data&geo=US&format=txt&startport=10000&count=2&split=rn" {
		t.Fatalf("query sent: %s", lastQuery)
	}
	if got := hosts(); got != "old:1,gw.9http.com:10000,gw.9http.com:10001" {
		t.Fatalf("list after append: %s", got)
	}
	if first := out["proxies"].([]interface{})[0].(map[string]interface{}); first["output_port"] != float64(40001) {
		t.Fatalf("first new proxy must sit on port 40001: %v", first)
	}
	if s.cfg.NineHTTP.Geo != "US" || s.cfg.NineHTTP.Group != "g" || s.cfg.NineHTTP.StartPort != 10000 {
		t.Fatalf("link fields must be remembered: %+v", s.cfg.NineHTTP)
	}

	// The same proxies again: nothing to add, nothing changes.
	if code, out = call(`{"mode":"append","base_url":"` + srv.URL + `","count":1}`); code != http.StatusConflict {
		t.Fatalf("duplicates: %d %v", code, out)
	}
	// More than the free ports: refused before the link is read.
	lastQuery = ""
	if code, _ = call(`{"mode":"append","base_url":"` + srv.URL + `","count":2}`); code != http.StatusBadRequest || lastQuery != "" {
		t.Fatalf("full group: code %d, link read: %q", code, lastQuery)
	}

	// Replace: the whole list is swapped.
	body = "gw.9http.com:10005\n"
	if code, out = call(`{"mode":"replace","base_url":"` + srv.URL + `","count":1}`); code != http.StatusOK {
		t.Fatalf("replace: %d %v", code, out)
	}
	if got := hosts(); got != "gw.9http.com:10005" {
		t.Fatalf("list after replace: %s", got)
	}

	// A provider error leaves the group alone.
	body = `{"code":403,"msg":"IP 1.2.3.4 not in whitelist","data":null}`
	if code, out = call(`{"mode":"replace","base_url":"` + srv.URL + `","count":1}`); code != http.StatusBadGateway || !strings.Contains(out["error"].(string), "whitelist") {
		t.Fatalf("provider error: %d %v", code, out)
	}
	if got := hosts(); got != "gw.9http.com:10005" {
		t.Fatalf("list after a failed fetch: %s", got)
	}
}

func TestGroupActionPath(t *testing.T) {
	if !groupAction("/api/groups/us/9http", "9http") {
		t.Fatal("action path must match")
	}
	if groupAction("/api/groups/9http", "9http") {
		t.Fatal("a group named like the action must not match")
	}
}

func init() {
	// No pauses between calls to the fake provider.
	nhMinGap, nhRateWait = 0, 0
}

// A session group fed by 9HTTP: the customer link puts a fresh proxy from
// the gen link on the port, and renew is refused.
func TestPubNewNineHTTP(t *testing.T) {
	calls := 0
	var lastQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		lastQuery = r.URL.RawQuery
		if calls == 1 {
			_, _ = io.WriteString(w, `{"code":429,"msg":"rate limit","data":null}`)
			return
		}
		_, _ = io.WriteString(w, "gw.9http.com:1"+jsonText(calls)+"\r\n")
	}))
	defer srv.Close()

	pubLastMu.Lock()
	pubLastNew = map[int]time.Time{}
	pubLastMu.Unlock()
	s := &Server{
		cfgPath: filepath.Join(t.TempDir(), "config.json"),
		cfgMu:   &sync.RWMutex{},
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		cfg: &config.AppConfig{
			VpsIp:        "203.0.113.1",
			NineHTTP:     config.NineHTTPConfig{BaseURL: srv.URL, Geo: "DE", StartPort: 10000, Count: 50},
			PortMappings: []config.PortMapping{{GroupName: "g", PortStart: 41000, PortEnd: 41004}},
			ProxyGroups: []config.ProxyGroup{{
				Name: "g", KeepHistory: true, Source: config.SourceNineHTTP,
				SessionAPI: &config.SessionAPIConfig{Enabled: true, Secret: "sec", Country: "US"},
				Proxies:    []config.ProxyEntry{{Host: "old", Port: 1, Type: "http", Status: "alive", ExternalIP: "9.9.9.9"}},
			}},
		},
	}
	call := func(h http.HandlerFunc, target string) (int, map[string]interface{}) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.SetPathValue("port", "41000")
		rec := httptest.NewRecorder()
		h(rec, req)
		var out map[string]interface{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	code, out := call(s.handlePubPortNew, "/api/pub/port/41000/new?key=sec")
	if code != http.StatusOK || out["success"] != true || out["country"] != "US" {
		t.Fatalf("new: %d %v", code, out)
	}
	// One proxy, the group's country, no start port; the rate-limited call was retried.
	if calls != 2 || lastQuery != "plan_name=data&geo=US&ttl=30&format=txt&count=1&split=rn" {
		t.Fatalf("calls=%d query=%s", calls, lastQuery)
	}
	if p := s.cfg.ProxyGroups[0].Proxies[0]; p.Host != "gw.9http.com" || p.Port != 12 {
		t.Fatalf("port 41000 must hold the new proxy, has %+v", p)
	}
	if h := s.loadHistory("g"); len(h.Snapshots) != 1 || h.Snapshots[0].Proxies[0].Host != "old" {
		t.Fatalf("the replaced proxy must be in the history: %+v", h.Snapshots)
	}

	// The country may be chosen per request.
	if code, out = call(s.handlePubPortNew, "/api/pub/port/41000/new?key=sec&country=jp"); code != http.StatusOK || !strings.Contains(lastQuery, "geo=JP") {
		t.Fatalf("new with country: %d %v, query %s", code, out, lastQuery)
	}
	// Recall works from the history, as for any session group.
	if code, out = call(s.handlePubPortRecall, "/api/pub/port/41000/recall?key=sec&ip=9.9.9.9"); code != http.StatusOK || out["restored"] != true {
		t.Fatalf("recall: %d %v", code, out)
	}
	if p := s.cfg.ProxyGroups[0].Proxies[0]; p.Host != "old" {
		t.Fatalf("recall must put the old proxy back, has %+v", p)
	}
	if code, out = call(s.handlePubPortRenew, "/api/pub/port/41000/renew?key=sec"); code != http.StatusBadRequest {
		t.Fatalf("renew must be refused for a 9HTTP group: %d %v", code, out)
	}
	if code, _ = call(s.handlePubPortNew, "/api/pub/port/41000/new?key=wrong"); code != http.StatusForbidden {
		t.Fatalf("wrong key: %d", code)
	}
}
