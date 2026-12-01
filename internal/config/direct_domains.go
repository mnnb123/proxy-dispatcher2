package config

import (
	"fmt"
	"net"
	"strings"
)

// MaxDirectDomains caps ProxyGroup.DirectDomains.
const MaxDirectDomains = 100

// NormalizeDirectDomains cleans a list of direct domains: lower case, no
// scheme, path, port, "*." prefix or duplicates. It fails on an entry that
// is not a domain name.
func NormalizeDirectDomains(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool)
	for _, raw := range in {
		d := strings.ToLower(strings.TrimSpace(raw))
		if i := strings.Index(d, "://"); i >= 0 {
			d = d[i+3:]
		}
		if i := strings.IndexAny(d, "/?#"); i >= 0 {
			d = d[:i]
		}
		if h, _, err := net.SplitHostPort(d); err == nil {
			d = h
		}
		d = strings.Trim(strings.TrimPrefix(d, "*."), ".")
		if d == "" {
			continue
		}
		if !validDomain(d) {
			return nil, fmt.Errorf("khong phai ten mien hop le: %q", raw)
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	if len(out) > MaxDirectDomains {
		return nil, fmt.Errorf("toi da %d ten mien", MaxDirectDomains)
	}
	return out, nil
}

// validDomain: at least two labels of letters, digits and hyphens. A bare
// IP or a single label (which would cover a whole TLD) is refused.
func validDomain(d string) bool {
	if len(d) > 253 || net.ParseIP(d) != nil {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
