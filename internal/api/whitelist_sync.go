package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"proxy-dispatcher/internal/config"
	"proxy-dispatcher/internal/security"
)

// Whitelist sync: a link that returns the client sites' current public IPs
// (their ISP changes them without notice). Every wlSyncEvery the link is read
// and each IP it lists is whitelisted. An IP the sync added that the link no
// longer lists is kept for wlSyncGrace, then expires; entries added by hand
// are never touched. A failed or empty read changes nothing.

const (
	wlSyncEvery = 60 * time.Second
	wlSyncGrace = time.Hour
	wlSyncMax   = 20 // a link listing more IPs than this is refused
)

var wlSyncState struct {
	mu      sync.Mutex
	at      time.Time
	err     string
	ips     []string
	lastLog string
}

// parseWANIPs reads the link's response: any shape parseIPList accepts.
// When the body also has {"lines":[{"line":"VNPT2","ip":"1.2.3.4"}]} the
// line name is returned as the IP's label.
func parseWANIPs(body []byte) map[string]string {
	out := make(map[string]string)
	for ip := range parseIPList(body) {
		out[ip] = ""
	}
	var doc struct {
		Lines []struct {
			Line string `json:"line"`
			IP   string `json:"ip"`
		} `json:"lines"`
	}
	if json.Unmarshal(body, &doc) == nil {
		for _, l := range doc.Lines {
			if ip := net.ParseIP(strings.TrimSpace(l.IP)); ip != nil {
				if _, ok := out[ip.String()]; ok {
					out[ip.String()] = wlSyncLabel(l.Line)
				}
			}
		}
	}
	return out
}

// wlSyncLabel keeps a line name safe to store and show: letters, digits and
// a few separators, at most 40 characters.
func wlSyncLabel(v string) string {
	var b strings.Builder
	for _, c := range v {
		if b.Len() >= 40 {
			break
		}
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == ' ' || c == '_' || c == '-' || c == '.' {
			b.WriteRune(c)
		}
	}
	return strings.TrimSpace(b.String())
}

// downloadWANIPs fetches the link and returns its public IPs with labels.
func downloadWANIPs(ctx context.Context, raw string) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, exclTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, fmt.Errorf("URL khong hop le")
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		// The transport error repeats the URL, which carries the link's key.
		return nil, fmt.Errorf("khong ket noi duoc toi link")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("doc phan hoi that bai")
	}
	all := parseWANIPs(body)
	ips := make(map[string]string, len(all))
	for v, label := range all {
		ip := net.ParseIP(v)
		if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() {
			continue
		}
		ips[v] = label
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("link khong tra ve IP cong cong nao")
	}
	if len(ips) > wlSyncMax {
		return nil, fmt.Errorf("link tra ve %d IP, toi da %d", len(ips), wlSyncMax)
	}
	return ips, nil
}

// wlSyncApply reconciles the whitelist with the link's IPs. It returns the
// IPs it added and whether anything changed.
func wlSyncApply(wm *security.WhitelistManager, ips map[string]string, now time.Time) (added []string, changed bool) {
	entries := wm.GetEntries()
	hasManual := make(map[string]bool)
	hasAuto := make(map[string]bool)
	for _, e := range entries {
		if e.Type == "cidr" {
			continue
		}
		if e.Auto {
			hasAuto[e.IP] = true
		} else {
			hasManual[e.IP] = true
		}
	}

	listed := make([]string, 0, len(ips))
	for ip := range ips {
		listed = append(listed, ip)
	}
	sort.Strings(listed)
	for _, ip := range listed {
		switch {
		case hasManual[ip]:
			// Already allowed by hand: leave it alone.
		case hasAuto[ip]:
			for _, e := range entries {
				if e.Auto && e.IP == ip && e.ExpiresAt != 0 {
					wm.SetExpiry(ip, 0) // back on the link: keep it
					changed = true
					break
				}
			}
		case wm.Matches(ip):
			// Covered by a CIDR entry.
		default:
			note := "auto"
			if ips[ip] != "" {
				note = "auto: " + ips[ip]
			}
			if err := wm.AddEntry(config.WhitelistEntry{IP: ip, Type: "single", Note: note, Auto: true, CreatedAt: now.Unix()}); err == nil {
				added = append(added, ip)
				changed = true
			}
		}
	}

	// IPs the sync added that the link no longer lists: let them expire.
	for _, e := range entries {
		if !e.Auto || e.Type == "cidr" || e.ExpiresAt != 0 || hasManual[e.IP] {
			continue
		}
		if _, ok := ips[e.IP]; !ok {
			wm.SetExpiry(e.IP, now.Add(wlSyncGrace).Unix())
			changed = true
		}
	}
	return added, changed
}

// StartWhitelistSync runs the sync loop until ctx is done.
func (s *Server) StartWhitelistSync(ctx context.Context) {
	go func() {
		t := time.NewTimer(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.wlSyncRun(ctx)
				t.Reset(wlSyncEvery)
			}
		}
	}()
}

// wlSyncRun reads the link once and applies it. Must be called without the
// config lock held.
func (s *Server) wlSyncRun(ctx context.Context) (added []string, err error) {
	s.cfgMu.RLock()
	raw := s.cfg.Whitelist.SyncURL
	s.cfgMu.RUnlock()
	if raw == "" {
		return nil, nil
	}
	ips, err := downloadWANIPs(ctx, raw)

	wlSyncState.mu.Lock()
	wlSyncState.at = time.Now()
	logLine := ""
	if err != nil {
		wlSyncState.err = err.Error()
		logLine = "error: " + err.Error()
	} else {
		wlSyncState.err = ""
		wlSyncState.ips = wlSyncState.ips[:0]
		for ip := range ips {
			wlSyncState.ips = append(wlSyncState.ips, ip)
		}
		sort.Strings(wlSyncState.ips)
	}
	// A broken link would otherwise log the same line every minute.
	repeat := logLine == wlSyncState.lastLog
	wlSyncState.lastLog = logLine
	wlSyncState.mu.Unlock()

	if err != nil {
		if !repeat {
			s.logger.Warn("whitelist sync: link could not be read, whitelist left as it is", "error", err)
		}
		return nil, err
	}

	s.cfgMu.Lock()
	if s.cfg.Whitelist.SyncURL != raw {
		s.cfgMu.Unlock()
		return nil, nil // the link was changed meanwhile
	}
	added, changed := wlSyncApply(s.whitelistMgr, ips, time.Now())
	var saveErr error
	if changed {
		s.cfg.Whitelist.Entries = s.whitelistMgr.GetEntries()
		if s.bruteGuard != nil {
			s.unbanWhitelisted()
		}
		saveErr = config.SaveConfig(s.cfgPath, s.cfg)
	}
	s.cfgMu.Unlock()

	if changed {
		s.logger.Info("whitelist sync: whitelist updated from the link", "added", added)
		if saveErr != nil {
			s.logger.Warn("whitelist sync: saving the config failed", "error", saveErr)
		} else if s.onConfigSave != nil {
			s.onConfigSave()
		}
	}
	return added, nil
}

// GET /api/config/whitelist/sync — the link and the result of the last read.
func (s *Server) handleGetWhitelistSync(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.RLock()
	raw := s.cfg.Whitelist.SyncURL
	s.cfgMu.RUnlock()
	out := map[string]interface{}{"url": raw, "interval_sec": int(wlSyncEvery / time.Second), "grace_sec": int(wlSyncGrace / time.Second)}
	wlSyncState.mu.Lock()
	if raw != "" && !wlSyncState.at.IsZero() {
		out["last_at"] = wlSyncState.at.Unix()
		out["last_error"] = wlSyncState.err
		out["ips"] = append([]string{}, wlSyncState.ips...)
	}
	wlSyncState.mu.Unlock()
	respondJSON(w, http.StatusOK, out)
}

// POST /api/config/whitelist/sync  {"url": "https://..."}  ("" turns it off)
// The link must return at least one IP before it is saved; its IPs are then
// whitelisted at once.
func (s *Server) handlePostWhitelistSync(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL string `json:"url"`
	}
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "bad json")
		return
	}
	raw := strings.TrimSpace(req.URL)
	if raw != "" {
		if err := validExcludeURL(raw); err != nil {
			respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		if _, err := downloadWANIPs(r.Context(), raw); err != nil {
			respondError(w, http.StatusBadGateway, "link khong dung duoc: "+err.Error())
			return
		}
	}
	s.cfgMu.Lock()
	prev := s.cfg.Whitelist.SyncURL
	s.cfg.Whitelist.SyncURL = raw
	err := config.SaveConfig(s.cfgPath, s.cfg)
	if err != nil {
		s.cfg.Whitelist.SyncURL = prev
	}
	s.cfgMu.Unlock()
	if err != nil {
		respondError(w, http.StatusInternalServerError, "save failed")
		return
	}
	out := map[string]interface{}{"status": "ok", "url": raw}
	if raw != "" {
		added, runErr := s.wlSyncRun(r.Context())
		if runErr != nil {
			out["warning"] = runErr.Error()
		}
		if added == nil {
			added = []string{}
		}
		out["added"] = added
	}
	respondJSON(w, http.StatusOK, out)
}
