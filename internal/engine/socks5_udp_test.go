package engine

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"proxy-dispatcher/internal/config"
)

// fakeUDPUpstream is a SOCKS5 proxy that only knows UDP ASSOCIATE: its relay
// sends every datagram straight back, header included.
func fakeUDPUpstream(t *testing.T) config.ProxyEntry {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); relay.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = relay.WriteToUDP(buf[:n], src)
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				greet := make([]byte, 3)
				if _, err := io.ReadFull(c, greet); err != nil {
					return
				}
				_, _ = c.Write([]byte{0x05, 0x00})
				req := make([]byte, 10)
				if _, err := io.ReadFull(c, req); err != nil || req[1] != 0x03 {
					return
				}
				// 0.0.0.0 as bound address: "the address you reached me at".
				port := relay.LocalAddr().(*net.UDPAddr).Port
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, byte(port >> 8), byte(port)})
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	// Type "http": 9HTTP entries are stored that way but speak SOCKS5 too.
	return config.ProxyEntry{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Type: "http"}
}

// udpFront runs one handler session and returns the client's control
// connection plus the channel the session result arrives on.
func udpFront(t *testing.T, upstream config.ProxyEntry, allowUDP bool) (net.Conn, <-chan *Socks5Result, <-chan error) {
	t.Helper()
	h := NewSocks5Handler(slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	done := make(chan *Socks5Result, 1)
	errs := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- nil
			errs <- err
			return
		}
		defer c.Close()
		_, bc, err := DetectProtocol(c)
		if err != nil {
			done <- nil
			errs <- err
			return
		}
		res, err := h.HandleConnection(context.Background(), bc, upstream, nil, "127.0.0.1", nil, true, nil, allowUDP)
		done <- res
		errs <- err
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	return c, done, errs
}

func TestSocks5UDPAssociateRelaysThroughUpstream(t *testing.T) {
	c, done, errs := udpFront(t, fakeUDPUpstream(t), true)
	host, port, err := readSOCKS5BoundAddr(c)
	if err != nil {
		t.Fatalf("associate reply: %v", err)
	}
	if host != "127.0.0.1" || port == 0 {
		t.Fatalf("relay address %s:%d, want 127.0.0.1:<port>", host, port)
	}
	u, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP(host), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	pkt := append([]byte{0, 0, 0, 0x01, 8, 8, 8, 8, 0, 53}, []byte("hello udp")...)
	if _, err := u.Write(pkt); err != nil {
		t.Fatal(err)
	}
	_ = u.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2048)
	n, err := u.Read(buf)
	if err != nil {
		t.Fatalf("no datagram back: %v", err)
	}
	if !bytes.Equal(buf[:n], pkt) {
		t.Fatalf("got %q, want %q", buf[:n], pkt)
	}

	c.Close() // closing the control connection ends the association
	select {
	case res := <-done:
		if err := <-errs; err != nil {
			t.Fatalf("session error: %v", err)
		}
		if res == nil || !res.UDP || res.RouteType != "proxy" {
			t.Fatalf("result %+v, want a proxied UDP session", res)
		}
		if res.DestHost != "8.8.8.8" || res.DestPort != "53" {
			t.Fatalf("destination %s:%s, want 8.8.8.8:53", res.DestHost, res.DestPort)
		}
		if res.BytesSent != int64(len(pkt)) || res.BytesRecv != int64(len(pkt)) {
			t.Fatalf("bytes sent/recv %d/%d, want %d each", res.BytesSent, res.BytesRecv, len(pkt))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("session did not end after the client closed")
	}
}

func TestSocks5UDPAssociateRefusedWhenOff(t *testing.T) {
	c, done, errs := udpFront(t, fakeUDPUpstream(t), false)
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatal(err)
	}
	if head[1] != socksRepNoCommand {
		t.Fatalf("reply code %d, want %d (command not supported)", head[1], socksRepNoCommand)
	}
	select {
	case res := <-done:
		if err := <-errs; err == nil || res == nil || !res.UDP {
			t.Fatalf("result %+v err %v, want a refused UDP session", res, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("session did not end")
	}
}

// An upstream that cannot do UDP: the client gets a failure reply, never a
// relay that would send its datagrams out from this server.
func TestSocks5UDPAssociateUpstreamWithoutUDP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			c.Close()
		}
	}()
	up := config.ProxyEntry{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Type: "http"}
	c, done, errs := udpFront(t, up, true)
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatal(err)
	}
	if head[1] != socksRepFailure {
		t.Fatalf("reply code %d, want %d (general failure)", head[1], socksRepFailure)
	}
	<-done
	if err := <-errs; err == nil {
		t.Fatal("want an error for an upstream without UDP")
	}
}
