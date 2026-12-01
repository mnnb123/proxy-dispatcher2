package api

import "testing"

func TestWSPortMatches(t *testing.T) {
	msg := []byte(`{"id":1,"domain":"a.com","port":443,"listen_port":40421,"method":"CONNECT"}`)
	cases := []struct {
		port int
		want bool
	}{
		{0, true},      // no port filter
		{40421, true},  // the entry's listen port
		{443, false},   // the destination port is not the listen port
		{4042, false},  // a prefix of the port
		{40422, false}, // another port
	}
	for _, c := range cases {
		if got := wsPortMatches(msg, c.port); got != c.want {
			t.Errorf("port %d: got %v, want %v", c.port, got, c.want)
		}
	}
	if wsPortMatches([]byte(`not json`), 40421) {
		t.Error("an unreadable message must not pass a port filter")
	}
}
