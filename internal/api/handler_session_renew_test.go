package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"proxy-dispatcher/internal/config"
)

// renewSite fakes the website's login, 24h list and Renew button.
type renewSite struct {
	mu      sync.Mutex
	rows    []map[string]interface{}
	offline map[string]bool // tracking ids whose IP is gone
	asked   []string        // tracking ids Renew was pressed for
	noAddr  bool            // the renew reply carries no address
}

func (f *renewSite) start(t *testing.T) config.ShopSocks5Config {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/account/login", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"status":"success","response":{"token":"tok"}}`)
	})
	mux.HandleFunc("/authenticator/checkVerify2faFrontend", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"status":"success"}`)
	})
	mux.HandleFunc("/sock_list/sock24h", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.URL.Query().Get("authorization") != "tok" {
			io.WriteString(w, `{"status":"fail","message":"login"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": "success", "response": f.rows})
	})
	mux.HandleFunc("/sock_list/renew_sock", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		var in struct {
			ID   json.Number `json:"tracking_id"`
			Auth string      `json:"authorization"`
		}
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &in); err != nil || in.Auth != "tok" {
			t.Errorf("bad renew body: %q", raw)
		}
		id := in.ID.String()
		f.asked = append(f.asked, id)
		if f.offline[id] {
			io.WriteString(w, `{"status":"fail","message":"no live ip"}`)
			return
		}
		for _, row := range f.rows {
			if json.Number(jsonText(row["id"])) != in.ID {
				continue
			}
			fresh := map[string]interface{}{"id": 900, "ip_real": row["ip_real"], "sock_country": "US", "sock_states": "Texas",
				"full_sock_encry": "10.9.9.9:7000:newuser:newpass"}
			f.rows = append([]map[string]interface{}{fresh}, f.rows...)
			if f.noAddr {
				io.WriteString(w, `{"status":"success","response":{"is_search_password":1}}`)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": "success", "response": fresh})
			return
		}
		io.WriteString(w, `{"status":"fail","message":"not found"}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	ssWeb.reset()
	return config.ShopSocks5Config{BaseURL: srv.URL, WebUser: "w", WebPass: "pw"}
}

func jsonText(v interface{}) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func (f *renewSite) pressed() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.asked...)
}

func renewServer(t *testing.T, c config.ShopSocks5Config) *Server {
	t.Helper()
	pubLastMu.Lock()
	pubLastRenew = map[int]time.Time{}
	pubLastMu.Unlock()
	return &Server{
		cfgPath: filepath.Join(t.TempDir(), "config.json"),
		cfgMu:   &sync.RWMutex{},
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		cfg: &config.AppConfig{
			VpsIp:        "203.0.113.1",
			ShopSocks5:   c,
			PortMappings: []config.PortMapping{{GroupName: "g", PortStart: 40000, PortEnd: 40004}},
			ProxyGroups: []config.ProxyGroup{{
				Name: "g", KeepHistory: true,
				SessionAPI: &config.SessionAPIConfig{Enabled: true, Secret: "s3cret", MinIntervalSec: 60},
				Proxies: []config.ProxyEntry{
					{Host: "10.0.0.1", Port: 1000, User: "u1", Pass: "p1", Type: "socks5", ExternalIP: "1.1.1.1", Country: "US"},
					{Host: "10.0.0.2", Port: 1000, User: "u2", Pass: "p2", Type: "socks5", ExternalIP: "2.2.2.2", Country: "US"},
				},
			}},
		},
	}
}

func renewCall(s *Server, port, query string) (int, map[string]interface{}) {
	req := httptest.NewRequest(http.MethodGet, "/api/pub/port/"+port+"/renew?"+query, nil)
	req.SetPathValue("port", port)
	rec := httptest.NewRecorder()
	s.handlePubPortRenew(rec, req)
	var out map[string]interface{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestPubPortRenew(t *testing.T) {
	rows := func() []map[string]interface{} {
		return []map[string]interface{}{
			// An older session on the same IP: the row with the port's own
			// credentials must win. The site writes the IP with dashes.
			{"id": 11, "ip_real": "1-1-1-1", "full_sock_encry": "10.0.0.7:1000:old:old"},
			{"id": 12, "ip_real": "1-1-1-1", "full_sock_encry": "10.0.0.1:1000:u1:p1"},
			{"id": 13, "ip_real": "2.2.2.2", "full_sock_encry": "10.0.0.2:1000:u2:p2"},
			{"id": 14, "ip_real": "5.5.5.5", "full_sock_encry": "10.0.0.5:1000:u5:p5"},
		}
	}

	t.Run("renews the port's IP and puts the new session on the port", func(t *testing.T) {
		f := &renewSite{rows: rows()}
		s := renewServer(t, f.start(t))
		code, out := renewCall(s, "40000", "key=s3cret")
		if code != http.StatusOK || out["success"] != true || out["ip"] != "1.1.1.1" || out["same_ip"] != true {
			t.Fatalf("got %d %v", code, out)
		}
		if got := f.pressed(); len(got) != 1 || got[0] != "12" {
			t.Fatalf("renew pressed for %v, want [12]", got)
		}
		p := s.cfg.ProxyGroups[0].Proxies[0]
		if p.Host != "10.9.9.9" || p.Port != 7000 || p.User != "newuser" || p.Pass != "newpass" || p.ExternalIP != "1.1.1.1" {
			t.Fatalf("port not updated: %+v", p)
		}
		if other := s.cfg.ProxyGroups[0].Proxies[1]; other.Host != "10.0.0.2" {
			t.Fatalf("another port changed: %+v", other)
		}
		// The replaced session is archived, and a second renew is too soon.
		if hf := s.loadHistory("g"); len(hf.Snapshots) != 1 || hf.Snapshots[0].Proxies[0].User != "u1" {
			t.Fatalf("history: %+v", hf)
		}
		if code, out = renewCall(s, "40000", "key=s3cret"); code != http.StatusTooManyRequests {
			t.Fatalf("second call: %d %v", code, out)
		}
		if got := f.pressed(); len(got) != 1 {
			t.Fatalf("renew pressed again: %v", got)
		}
	})

	t.Run("offline IP: one attempt, the port keeps its proxy", func(t *testing.T) {
		f := &renewSite{rows: rows(), offline: map[string]bool{"13": true}}
		s := renewServer(t, f.start(t))
		code, out := renewCall(s, "40001", "key=s3cret")
		if code != http.StatusBadGateway || out["success"] != false {
			t.Fatalf("got %d %v", code, out)
		}
		if got := f.pressed(); len(got) != 1 {
			t.Fatalf("renew pressed %d times, want 1", len(got))
		}
		if p := s.cfg.ProxyGroups[0].Proxies[1]; p.User != "u2" {
			t.Fatalf("port changed: %+v", p)
		}
		// A refusal is not a website problem: the web path is not paused.
		if _, _, err := ssWeb.list24h(context.Background(), s.cfg.ShopSocks5); err != nil {
			t.Fatalf("web path paused after a refused renew: %v", err)
		}
	})

	t.Run("ip=: an IP from the group's history goes onto an empty port", func(t *testing.T) {
		f := &renewSite{rows: rows()}
		s := renewServer(t, f.start(t))
		if err := s.saveHistory("g", histFile{Snapshots: []histSnapshot{{ID: "a", Reason: "swap",
			Proxies: []histProxy{{Host: "10.0.0.5", Port: 1000, User: "u5", Pass: "p5", ExternalIP: "5.5.5.5"}}}}}); err != nil {
			t.Fatal(err)
		}
		code, out := renewCall(s, "40003", "key=s3cret&ip=5.5.5.5")
		if code != http.StatusOK || out["ip"] != "5.5.5.5" {
			t.Fatalf("got %d %v", code, out)
		}
		if p := s.cfg.ProxyGroups[0].Proxies[3]; p.User != "newuser" || p.ExternalIP != "5.5.5.5" {
			t.Fatalf("port 40003: %+v", p)
		}
	})

	t.Run("refusals that never reach the Renew button", func(t *testing.T) {
		f := &renewSite{rows: rows()}
		c := f.start(t)
		s := renewServer(t, c)
		for name, tc := range map[string]struct {
			port, query string
			want        int
		}{
			"wrong key":               {"40000", "key=nope", http.StatusForbidden},
			"port of no group":        {"30000", "key=s3cret", http.StatusForbidden},
			"IP on another port":      {"40000", "key=s3cret&ip=2.2.2.2", http.StatusConflict},
			"IP the group never used": {"40000", "key=s3cret&ip=5.5.5.5", http.StatusNotFound},
			"not an IP":               {"40000", "key=s3cret&ip=abc", http.StatusBadRequest},
			"empty port without ip":   {"40004", "key=s3cret", http.StatusBadRequest},
		} {
			if code, out := renewCall(s, tc.port, tc.query); code != tc.want {
				t.Errorf("%s: got %d %v, want %d", name, code, out, tc.want)
			}
		}
		// Not in the 24h list any more.
		s.cfg.ProxyGroups[0].Proxies[1].ExternalIP = "8.8.8.8"
		if code, out := renewCall(s, "40001", "key=s3cret"); code != http.StatusNotFound {
			t.Errorf("IP outside the 24h list: got %d %v", code, out)
		}
		// No website account.
		s.cfg.ShopSocks5.WebPass = ""
		if code, out := renewCall(s, "40000", "key=s3cret"); code != http.StatusServiceUnavailable {
			t.Errorf("no web account: got %d %v", code, out)
		}
		if got := f.pressed(); len(got) != 0 {
			t.Fatalf("renew pressed: %v", got)
		}
	})

	t.Run("reply without the address: read from the list", func(t *testing.T) {
		f := &renewSite{rows: rows(), noAddr: true}
		s := renewServer(t, f.start(t))
		code, out := renewCall(s, "40001", "key=s3cret")
		if code != http.StatusOK {
			t.Fatalf("got %d %v", code, out)
		}
		if p := s.cfg.ProxyGroups[0].Proxies[1]; p.User != "newuser" || p.ExternalIP != "2.2.2.2" {
			t.Fatalf("port: %+v", p)
		}
	})
}

func TestPubNewTypeAndLevel(t *testing.T) {
	var got url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got = r.PostForm
		io.WriteString(w, `{"success":true,"response":[{"sock_ip":"10.3.0.1:1080","user_name":"u","password":"p","ip_real":"7.7.7.7","country_code":"DE"}]}`)
	}))
	defer srv.Close()
	s := renewServer(t, config.ShopSocks5Config{BaseURL: srv.URL, UserName: "u", APIToken: "t"})
	api := s.cfg.ProxyGroups[0].SessionAPI
	api.MinIntervalSec, api.Country, api.SockType, api.Level = 0, "US", "hosting", "3"
	call := func(query string) (int, map[string]interface{}) {
		req := httptest.NewRequest(http.MethodGet, "/api/pub/port/40002/new?key=s3cret"+query, nil)
		req.SetPathValue("port", "40002")
		rec := httptest.NewRecorder()
		s.handlePubPortNew(rec, req)
		var out map[string]interface{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	if code, out := call("&country=de&type=Residential&level=low"); code != http.StatusOK || out["ip"] != "7.7.7.7" {
		t.Fatalf("got %d %v", code, out)
	}
	if got.Get("country") != "DE" || got.Get("sock_type") != "residential" || got.Get("level") != "1" {
		t.Fatalf("provider was asked for %v", got)
	}
	// Left out: the operator's defaults apply.
	if code, out := call(""); code != http.StatusOK {
		t.Fatalf("got %d %v", code, out)
	}
	if got.Get("country") != "US" || got.Get("sock_type") != "hosting" || got.Get("level") != "3" {
		t.Fatalf("defaults: provider was asked for %v", got)
	}
	for _, bad := range []string{"&type=vip", "&level=9", "&level=cheap"} {
		if code, _ := call(bad); code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400", bad, code)
		}
	}
}
