package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"proxy-dispatcher/internal/config"
	"proxy-dispatcher/internal/parser"
)

// 9HTTP integration: the provider's "gen" link returns a proxy list (one
// per line). The panel builds the link from a few fields, reads it from
// this server (9HTTP authorises by the caller's IP, so the server's IP must
// be in the 9HTTP whitelist) and puts the proxies into a group.

const (
	nhDefaultBase = "https://global.9http.com/gen"
	nhMaxCount    = 2000
	// Range the provider accepts for startport.
	nhPortMin = 10000
	nhPortMax = 29999
)

// nhFetchMu serialises fetches so two requests cannot both pass the
// capacity check for the same free ports.
var nhFetchMu sync.Mutex

var nhHTTPClient = &http.Client{Timeout: 30 * time.Second}

// The provider answers "rate limit" (code 429) to calls that follow each
// other too closely: calls are spaced by nhMinGap, and a rate-limited call
// is tried once more after nhRateWait.
var (
	errNHRate  = errors.New("rate limit")
	nhMinGap   = 2500 * time.Millisecond
	nhRateWait = 6 * time.Second
	nhGate     struct {
		mu   sync.Mutex
		last time.Time
	}
)

// nhSessionTTL is the ttl sent for session groups when none is stored.
const nhSessionTTL = "30"

// nhRounds caps calls per request when dead or duplicate proxies are being
// replaced.
const nhRounds = 3

func nhSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// nhNormalize fills defaults and validates the link fields.
func nhNormalize(c *config.NineHTTPConfig) error {
	c.BaseURL = strings.TrimSpace(c.BaseURL)
	if c.BaseURL == "" {
		c.BaseURL = nhDefaultBase
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("link goc khong hop le (vi du %s)", nhDefaultBase)
	}
	// Only the address is kept: the query is rebuilt from the fields.
	u.RawQuery, u.Fragment, u.User = "", "", nil
	c.BaseURL = u.String()

	c.PlanName = strings.TrimSpace(c.PlanName)
	if c.PlanName == "" {
		c.PlanName = "data"
	}
	c.Geo = strings.TrimSpace(c.Geo)
	c.TTL = strings.TrimSpace(c.TTL)
	if len(c.PlanName) > 64 || len(c.Geo) > 64 || len(c.TTL) > 32 {
		return fmt.Errorf("plan_name / geo / ttl qua dai")
	}
	if c.Count == 0 {
		c.Count = 1
	}
	if c.Count < 1 || c.Count > nhMaxCount {
		return fmt.Errorf("count phai tu 1 den %d", nhMaxCount)
	}
	if c.StartPort != 0 {
		if c.StartPort < nhPortMin || c.StartPort > nhPortMax {
			return fmt.Errorf("startport phai trong khoang %d-%d (bo trong = khong gui)", nhPortMin, nhPortMax)
		}
		if last := c.StartPort + c.Count - 1; last > nhPortMax {
			return fmt.Errorf("startport %d + %d proxy vuot qua %d", c.StartPort, c.Count, nhPortMax)
		}
	}
	c.ProxyType = strings.ToLower(strings.TrimSpace(c.ProxyType))
	if c.ProxyType == "" {
		c.ProxyType = "http"
	}
	if c.ProxyType != "http" && c.ProxyType != "socks5" {
		return fmt.Errorf("proxy_type phai la http hoac socks5")
	}
	return nil
}

// nhURL builds the gen link, parameters in the order the provider documents.
func nhURL(c config.NineHTTPConfig) string {
	var b strings.Builder
	b.WriteString(c.BaseURL)
	b.WriteString("?plan_name=" + url.QueryEscape(c.PlanName))
	if c.Geo != "" {
		b.WriteString("&geo=" + url.QueryEscape(c.Geo))
	}
	if c.TTL != "" {
		b.WriteString("&ttl=" + url.QueryEscape(c.TTL))
	}
	b.WriteString("&format=txt")
	if c.StartPort != 0 {
		b.WriteString("&startport=" + strconv.Itoa(c.StartPort))
	}
	b.WriteString("&count=" + strconv.Itoa(c.Count))
	b.WriteString("&split=rn")
	return b.String()
}

// nhParse turns the provider's answer into proxies. The list comes as plain
// text; errors (and format=json answers) come as a JSON object, with HTTP
// status 200 either way.
func nhParse(body []byte, ptype string) ([]config.ProxyEntry, error) {
	text := strings.TrimSpace(string(body))
	if text == "" {
		return nil, fmt.Errorf("9HTTP tra ve noi dung rong")
	}
	if strings.HasPrefix(text, "{") {
		var env struct {
			Code json.Number     `json:"code"`
			Msg  string          `json:"msg"`
			Err  string          `json:"error"`
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal([]byte(text), &env); err == nil {
			if list := nhDataLines(env.Data); list != "" {
				text = list
			} else {
				msg := env.Msg
				if msg == "" {
					msg = env.Err
				}
				if msg == "" {
					msg = "khong co proxy nao trong ket qua"
				}
				if env.Code.String() == "429" {
					return nil, fmt.Errorf("9HTTP: %s (code 429): %w", msg, errNHRate)
				}
				return nil, fmt.Errorf("9HTTP: %s (code %s)", msg, env.Code.String())
			}
		}
	}
	entries, _ := parser.ParseProxyList(text, ptype)
	seen := make(map[string]bool, len(entries))
	out := entries[:0]
	for i := range entries {
		if k := proxyKey(&entries[i]); !seen[k] {
			seen[k] = true
			out = append(out, entries[i])
		}
	}
	if len(out) == 0 {
		if len(text) > 200 {
			text = text[:200] + "…"
		}
		return nil, fmt.Errorf("khong doc duoc proxy nao tu ket qua 9HTTP: %s", text)
	}
	return out, nil
}

// nhDataLines flattens the "data" field of a JSON answer into one proxy per
// line: a string, a list of strings, or a list of objects.
func nhDataLines(data json.RawMessage) string {
	if len(data) == 0 || string(data) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(data, &s) == nil {
		return s
	}
	var list []json.RawMessage
	if json.Unmarshal(data, &list) != nil {
		var obj map[string]json.RawMessage
		if json.Unmarshal(data, &obj) != nil {
			return ""
		}
		// {"list": [...]} / {"proxies": [...]}
		for _, k := range []string{"list", "proxies", "proxy_list", "data"} {
			if v, ok := obj[k]; ok {
				return nhDataLines(v)
			}
		}
		return ""
	}
	var lines []string
	for _, item := range list {
		if json.Unmarshal(item, &s) == nil {
			lines = append(lines, s)
			continue
		}
		var o map[string]interface{}
		if json.Unmarshal(item, &o) != nil {
			continue
		}
		pick := func(keys ...string) string {
			for _, k := range keys {
				switch v := o[k].(type) {
				case string:
					if v != "" {
						return v
					}
				case float64:
					return strconv.FormatFloat(v, 'f', -1, 64)
				}
			}
			return ""
		}
		host, port := pick("ip", "host", "server", "domain"), pick("port")
		if host == "" || port == "" {
			continue
		}
		line := host + ":" + port
		if user := pick("username", "user"); user != "" {
			line += ":" + user + ":" + pick("password", "pass")
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// nhFetch reads the gen link and returns the proxies it lists.
func nhFetch(ctx context.Context, c config.NineHTTPConfig) ([]config.ProxyEntry, error) {
	nhGate.mu.Lock()
	defer nhGate.mu.Unlock()
	for attempt := 0; ; attempt++ {
		if err := nhSleep(ctx, nhMinGap-time.Since(nhGate.last)); err != nil {
			return nil, fmt.Errorf("khong goi duoc 9HTTP: %w", err)
		}
		entries, err := nhFetchOnce(ctx, c)
		nhGate.last = time.Now()
		if attempt > 0 || !errors.Is(err, errNHRate) {
			return entries, err
		}
		if err := nhSleep(ctx, nhRateWait); err != nil {
			return nil, fmt.Errorf("khong goi duoc 9HTTP: %w", err)
		}
	}
}

func nhFetchOnce(ctx context.Context, c config.NineHTTPConfig) ([]config.ProxyEntry, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, nhURL(c), nil)
	if err != nil {
		return nil, err
	}
	resp, err := nhHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("khong goi duoc 9HTTP: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("khong doc duoc ket qua 9HTTP: %w", err)
	}
	entries, err := nhParse(body, c.ProxyType)
	if err != nil && resp.StatusCode >= 400 {
		return nil, fmt.Errorf("%w (HTTP %d)", err, resp.StatusCode)
	}
	return entries, err
}

// nhTake reads the gen link until it has c.Count usable proxies, in at most
// nhRounds calls. With probe every proxy is tested first: its exit IP is
// recorded, dead ones are dropped, and so are those whose exit IP is in
// known (nil = no IP filter). got counts every proxy the link returned.
func (s *Server) nhTake(ctx context.Context, c config.NineHTTPConfig, known map[string]bool, probe bool) (out []config.ProxyEntry, got, dups, dead int, err error) {
	probe = probe && s.healthChecker != nil
	want := c.Count
	country := ""
	if len(c.Geo) == 2 {
		country = strings.ToUpper(c.Geo)
	}
	seen := map[string]bool{}
	for round := 0; round < nhRounds && len(out) < want; round++ {
		c.Count = want - len(out)
		entries, e := nhFetch(ctx, c)
		if e != nil {
			if len(out) == 0 {
				return nil, got, dups, dead, e
			}
			break
		}
		got += len(entries)
		fresh := entries[:0]
		for i := range entries {
			if k := proxyKey(&entries[i]); !seen[k] {
				seen[k] = true
				entries[i].Country = country
				fresh = append(fresh, entries[i])
			}
		}
		if len(fresh) == 0 {
			break
		}
		if probe {
			ptrs := make([]*config.ProxyEntry, len(fresh))
			for i := range fresh {
				ptrs[i] = &fresh[i]
			}
			s.healthChecker.CheckProxiesPriority(ptrs)
		}
		for _, p := range fresh {
			if probe {
				if p.Status == "dead" {
					dead++
					continue
				}
				if known != nil && p.ExternalIP != "" {
					if known[p.ExternalIP] {
						dups++
						continue
					}
					known[p.ExternalIP] = true
				}
			}
			out = append(out, p)
		}
		if c.StartPort != 0 {
			break // a fixed start port returns the same proxies again
		}
	}
	return out, got, dups, dead, nil
}

// nhTakeFor takes n fresh, working proxies for a session group fed by 9HTTP
// (customer API, auto-keep): the stored link fields without a start port, so
// the provider hands out new ports, and country in place of the stored geo
// when given. The exclude list always applies; unique also refuses IPs the
// group has now and, with history, every IP it has had. Must be called
// without the config lock.
func (s *Server) nhTakeFor(ctx context.Context, group string, n int, country string, unique, history bool) (out []config.ProxyEntry, got, dups int, err error) {
	s.cfgMu.RLock()
	c := s.nhConfig()
	s.cfgMu.RUnlock()
	c.Count, c.StartPort = n, 0
	if country != "" {
		c.Geo = country
	}
	// Without ttl the provider changes the exit IP on every request; a port
	// of a session group must keep one IP until it is changed on purpose.
	if c.TTL == "" {
		c.TTL = nhSessionTTL
	}
	known, err := s.ssKnown(ctx, group, unique, history)
	if err != nil {
		return nil, 0, 0, err
	}
	nhFetchMu.Lock()
	defer nhFetchMu.Unlock()
	out, got, dups, dead, err := s.nhTake(ctx, c, known, true)
	if err == nil && len(out) == 0 {
		err = fmt.Errorf("9HTTP tra ve %d proxy nhung khong dung duoc cai nao (%d chet, %d trung IP cu / IP loai tru)", got, dead, dups)
	}
	return out, got, dups, err
}

// nhConfig returns the stored settings with defaults filled in. Caller
// holds the config lock.
func (s *Server) nhConfig() config.NineHTTPConfig {
	c := s.cfg.NineHTTP
	_ = nhNormalize(&c)
	return c
}

// GET /api/config/9http
func (s *Server) handleGetNineHTTP(w http.ResponseWriter, r *http.Request) {
	c := s.nhConfig()
	respondJSON(w, http.StatusOK, map[string]interface{}{"config": c, "url": nhURL(c)})
}

// POST /api/config/9http — saves the link fields.
func (s *Server) handlePostNineHTTP(w http.ResponseWriter, r *http.Request) {
	var c config.NineHTTPConfig
	if err := decodeJSON(r, &c); err != nil {
		respondError(w, http.StatusBadRequest, "bad json")
		return
	}
	if err := nhNormalize(&c); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	prev := s.cfg.NineHTTP
	s.cfg.NineHTTP = c
	if err := config.SaveConfig(s.cfgPath, s.cfg); err != nil {
		s.cfg.NineHTTP = prev
		respondError(w, http.StatusInternalServerError, "save failed")
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "config": c, "url": nhURL(c)})
}

// nhRow is a fetched proxy as shown in the panel: no password.
type nhRow struct {
	OutputPort int    `json:"output_port,omitempty"`
	Proxy      string `json:"proxy"`
	User       string `json:"user,omitempty"`
	Type       string `json:"type"`
	ExternalIP string `json:"external_ip,omitempty"`
}

func nhRows(entries []config.ProxyEntry, firstPort int) []nhRow {
	rows := make([]nhRow, len(entries))
	for i, p := range entries {
		rows[i] = nhRow{Proxy: fmt.Sprintf("%s:%d", p.Host, p.Port), User: p.User, Type: p.Type, ExternalIP: p.ExternalIP}
		if firstPort > 0 {
			rows[i].OutputPort = firstPort + i
		}
	}
	return rows
}

// POST /api/config/9http/test — reads the link and shows what it returns;
// nothing is saved or changed. Runs without the config lock.
func (s *Server) handleNineHTTPTest(w http.ResponseWriter, r *http.Request) {
	var c config.NineHTTPConfig
	if err := decodeJSON(r, &c); err != nil {
		respondError(w, http.StatusBadRequest, "bad json")
		return
	}
	if err := nhNormalize(&c); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	entries, err := nhFetch(ctx, c)
	if err != nil {
		respondError(w, http.StatusBadGateway, err.Error())
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"status": "ok", "url": nhURL(c), "count": len(entries), "proxies": nhRows(entries, 0),
	})
}

// nhRoom checks that n proxies fit the group. Caller holds the config lock.
func (s *Server) nhRoom(name, mode string, n int) error {
	idx := s.findGroup(name)
	if idx < 0 {
		return fmt.Errorf("group not found")
	}
	m, mapped := s.groupMapping(name)
	if !mapped {
		return fmt.Errorf("nhom chua co dai port")
	}
	capacity := m.PortEnd - m.PortStart + 1
	if mode == "replace" {
		if n > capacity {
			return fmt.Errorf("nhom chi co %d port, khong du cho %d proxy", capacity, n)
		}
		return nil
	}
	if free := capacity - len(s.cfg.ProxyGroups[idx].Proxies); n > free {
		return fmt.Errorf("nhom chi con %d port trong, khong du cho %d proxy", free, n)
	}
	return nil
}

// POST /api/groups/{name}/9http
// {"mode": "append"|"replace", ...link fields}
// Reads the gen link and puts the proxies into the group: at the free ports
// after the current list, or in place of the whole list. The link fields
// used are remembered. Runs without the config lock while reading the link.
func (s *Server) handleNineHTTPFetch(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req struct {
		config.NineHTTPConfig
		Mode string `json:"mode"`
		// Unique (session groups): drop proxies whose exit IP the group
		// already had, now or in its history.
		Unique bool `json:"unique"`
	}
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "bad json")
		return
	}
	c := req.NineHTTPConfig
	if err := nhNormalize(&c); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	mode := req.Mode
	if mode == "" {
		mode = "append"
	}
	if mode != "append" && mode != "replace" {
		respondError(w, http.StatusBadRequest, "mode must be append or replace")
		return
	}
	c.Group = name

	nhFetchMu.Lock()
	defer nhFetchMu.Unlock()

	s.cfgMu.RLock()
	err := s.nhRoom(name, mode, c.Count)
	session := false
	if idx := s.findGroup(name); idx >= 0 {
		session = s.cfg.ProxyGroups[idx].KeepHistory
	}
	s.cfgMu.RUnlock()
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 150*time.Second)
	defer cancel()
	// Session groups: every proxy is tested so its exit IP is on record (for
	// search, recall and the duplicate filters) and dead ones are left out.
	var known map[string]bool
	if session {
		if known, err = s.ssKnown(ctx, name, req.Unique, true); err != nil {
			respondError(w, http.StatusBadGateway, err.Error())
			return
		}
	}
	entries, got, dups, dead, err := s.nhTake(ctx, c, known, session)
	if err != nil {
		respondError(w, http.StatusBadGateway, err.Error())
		return
	}
	if len(entries) == 0 {
		respondError(w, http.StatusBadGateway, fmt.Sprintf("9HTTP tra ve %d proxy nhung khong dung duoc cai nao (%d chet, %d trung IP cu / IP loai tru)", got, dead, dups))
		return
	}

	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()

	idx := s.findGroup(name)
	if idx < 0 {
		respondError(w, http.StatusNotFound, "group not found")
		return
	}
	g := s.cfg.ProxyGroups[idx]
	skipped := 0
	if mode == "append" {
		// A proxy the group already has keeps its port and is not added twice.
		have := make(map[string]bool, len(g.Proxies))
		for i := range g.Proxies {
			have[proxyKey(&g.Proxies[i])] = true
		}
		fresh := entries[:0]
		for i := range entries {
			if have[proxyKey(&entries[i])] {
				skipped++
				continue
			}
			fresh = append(fresh, entries[i])
		}
		entries = fresh
		if len(entries) == 0 {
			respondError(w, http.StatusConflict, fmt.Sprintf("9HTTP tra ve %d proxy, tat ca da co trong nhom (doi startport hoac dung \"thay ca list\")", skipped))
			return
		}
	}
	if err := s.nhRoom(name, mode, len(entries)); err != nil {
		respondError(w, http.StatusConflict, err.Error())
		return
	}
	m, _ := s.groupMapping(name)
	firstPort := m.PortStart

	// applyGroupChange saves the whole config, link fields included.
	prevNH := s.cfg.NineHTTP
	s.cfg.NineHTTP = c
	if mode == "replace" {
		if err = s.replaceGroupProxies(idx, entries, "replace"); err == nil {
			s.probeAsync(name, 0, len(entries))
		}
	} else {
		firstPort = m.PortStart + len(g.Proxies)
		all := make([]config.ProxyEntry, 0, len(g.Proxies)+len(entries))
		all = append(append(all, g.Proxies...), entries...)
		if err = s.setGroupProxies(idx, all); err == nil {
			s.probeAsync(name, len(g.Proxies), len(entries))
		}
	}
	if err != nil {
		s.cfg.NineHTTP = prevNH
		respondError(w, http.StatusInternalServerError, err.Error())
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"status": "ok", "mode": mode, "requested": c.Count, "count": len(entries),
		"skipped": skipped, "proxies": nhRows(entries, firstPort), "url": nhURL(c),
		"duplicates": dups, "dead": dead,
	})
}
