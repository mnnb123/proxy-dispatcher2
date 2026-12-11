package api

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"proxy-dispatcher/internal/config"
	"proxy-dispatcher/internal/shopsocks5"
)

// find24h picks the row of the 24h list to renew: the row with exactly the
// credentials the port uses now when there is one, otherwise the first row
// with the wanted exit IP.
func find24h(rows []shopsocks5.Web24hSock, ip string, cur config.ProxyEntry) *shopsocks5.Web24hSock {
	var byIP *shopsocks5.Web24hSock
	for i := range rows {
		if rows[i].ExitIP() != ip {
			continue
		}
		if sk, ok := rows[i].Sock(); ok && !cur.IsEmpty() &&
			sk.SockIP == net.JoinHostPort(cur.Host, strconv.Itoa(cur.Port)) && sk.User == cur.User && sk.Pass == cur.Pass {
			return &rows[i]
		}
		if byIP == nil {
			byIP = &rows[i]
		}
	}
	return byIP
}

// /api/pub/port/{port}/renew?key=...[&ip=1.2.3.4]
// Presses the provider's "Renew session" for the port's IP (or for an IP the
// group used before, with ip=) and puts the renewed sock on the port. The
// provider only renews socks taken in the last 24 hours whose exit IP is
// still online.
func (s *Server) handlePubPortRenew(w http.ResponseWriter, r *http.Request) {
	port, key, ok := pubParams(r)
	ipArg := strings.TrimSpace(r.URL.Query().Get("ip"))
	mu, got := pubLockPort(port)
	if !got {
		pubFail(w, http.StatusTooManyRequests, "a change is already running for this port")
		return
	}
	defer mu.Unlock()

	s.cfgMu.RLock()
	t, found := s.pubResolve(port, key)
	if !ok || !found {
		s.cfgMu.RUnlock()
		pubFail(w, http.StatusForbidden, "invalid port or key")
		return
	}
	if ipArg != "" && net.ParseIP(ipArg) == nil {
		s.cfgMu.RUnlock()
		pubFail(w, http.StatusBadRequest, "ip must be an IP address, e.g. ?ip=1.2.3.4")
		return
	}
	if t.source == config.SourceNineHTTP {
		s.cfgMu.RUnlock()
		pubFail(w, http.StatusBadRequest, "renew is not available for this port; request a new IP or recall an old one")
		return
	}
	c := s.cfg.ShopSocks5
	g := s.cfg.ProxyGroups[t.idx]
	var cur config.ProxyEntry
	if t.pos < len(g.Proxies) {
		cur = g.Proxies[t.pos]
	}
	ip := ipArg
	if ip == "" {
		ip = cur.ExternalIP
	}
	if ip == "" {
		s.cfgMu.RUnlock()
		pubFail(w, http.StatusBadRequest, "the port has no IP to renew; pass ?ip=1.2.3.4")
		return
	}
	if cur.IsEmpty() || cur.ExternalIP != ip {
		// Renewing another IP onto this port: same rules as recall.
		cur = config.ProxyEntry{}
		for i, p := range g.Proxies {
			if i != t.pos && p.ExternalIP == ip {
				s.cfgMu.RUnlock()
				pubFail(w, http.StatusConflict, "this IP is in use on another port")
				return
			}
		}
		used := false
		for _, sn := range s.loadHistory(t.group).Snapshots {
			for i := range sn.Proxies {
				used = used || sn.Proxies[i].ExternalIP == ip
			}
		}
		if !used {
			s.cfgMu.RUnlock()
			pubFail(w, http.StatusNotFound, "this IP was never used in this group")
			return
		}
	}
	s.cfgMu.RUnlock()

	if wait := t.api.MinIntervalSec; wait > 0 {
		pubLastMu.Lock()
		left := time.Duration(wait)*time.Second - time.Since(pubLastRenew[port])
		pubLastMu.Unlock()
		if left > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(left.Seconds())+1))
			respondJSON(w, http.StatusTooManyRequests, map[string]interface{}{
				"success": false, "error": "too soon, wait before renewing again", "retry_after_sec": int(left.Seconds()) + 1,
			})
			return
		}
	}
	if c.WebUser == "" || c.WebPass == "" {
		pubFail(w, http.StatusServiceUnavailable, "the provider website account is not configured")
		return
	}
	said := func(err error) string { return strings.TrimPrefix(err.Error(), "shopsocks5 web: ") }
	ctx, cancel := context.WithTimeout(r.Context(), 150*time.Second)
	defer cancel()

	rows, cl, err := ssWeb.list24h(ctx, c)
	if err != nil {
		s.logger.Warn("session api: renew: 24h list unavailable", "port", port, "error", err)
		pubFail(w, http.StatusBadGateway, "provider website unavailable: "+said(err))
		return
	}
	row := find24h(rows, ip, cur)
	if row == nil {
		pubFail(w, http.StatusNotFound, "this IP is not among the socks taken in the last 24 hours; request a new IP instead")
		return
	}
	// One attempt only: a renewal may cost quota, so it is never retried.
	renewed, err := cl.Renew(ctx, row.ID)
	if err != nil {
		s.logger.Warn("session api: renew refused", "port", port, "ip", ip, "error", err)
		pubFail(w, http.StatusBadGateway, "renew failed (the IP is probably offline): "+said(err))
		return
	}
	sk, good := renewed.Sock()
	if !good {
		// The reply did not carry the new address: read it from the list.
		if again, _, e := ssWeb.list24h(ctx, c); e == nil {
			for i := range again {
				if n, ok := again[i].Sock(); ok && again[i].ExitIP() == ip && again[i].Full != row.Full {
					sk, good = n, true
					break
				}
			}
		}
	}
	if !good {
		s.logger.Warn("session api: renewed but no address came back", "port", port, "ip", ip)
		s.notifyProblem("pub", 30*time.Minute, fmt.Sprintf("Gia han IP %s (port %d) xong nhung trang khong tra dia chi sock moi; xem trang Socks5 24H.", ip, port))
		pubFail(w, http.StatusBadGateway, "renewed, but the provider did not return the new address")
		return
	}
	if sk.IPReal == "" {
		sk.IPReal = ip
	}
	if sk.Country == "" {
		sk.Country = cur.Country
	}
	entries := socksToEntries([]shopsocks5.Sock{sk})
	if len(entries) == 0 {
		pubFail(w, http.StatusBadGateway, "renewed, but the provider returned an unusable address")
		return
	}

	s.cfgMu.Lock()
	t2, still := s.pubResolve(port, key)
	if !still || t2.group != t.group {
		s.stashFetched(t.group, entries)
		s.cfgMu.Unlock()
		pubFail(w, http.StatusConflict, "port changed while the request was running")
		return
	}
	_, status, err := s.placeAtPort(t2.idx, entries[0], port)
	addr := s.pubProxyAddr(port)
	if err != nil {
		s.stashFetched(t.group, entries)
	}
	s.cfgMu.Unlock()
	if err != nil {
		s.logger.Warn("session api: could not place renewed sock", "port", port, "error", err)
		pubFail(w, status, "could not apply the renewed proxy")
		return
	}
	pubLastMu.Lock()
	pubLastRenew[port] = time.Now()
	pubLastMu.Unlock()
	s.logger.Info("session api: renewed IP", "group", t.group, "port", port, "ip", sk.IPReal)
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"success": true, "port": port, "proxy": addr, "ip": sk.IPReal, "requested_ip": ip, "same_ip": sk.IPReal == ip,
		"country": sk.Country, "state": sk.State, "city": sk.City, "isp": sk.ISP,
	})
}
