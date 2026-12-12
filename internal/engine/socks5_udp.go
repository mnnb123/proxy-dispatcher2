package engine

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	socks5 "github.com/armon/go-socks5"

	"proxy-dispatcher/internal/config"
)

const (
	// udpIdleTimeout ends a UDP association that carried no datagram for
	// this long, even if the client keeps its TCP connection open.
	udpIdleTimeout = 5 * time.Minute
	// maxUDPAssociations caps the UDP associations open at once (each one
	// holds two UDP sockets and a TCP connection to the upstream proxy).
	maxUDPAssociations = 2000
)

var udpAssociations atomic.Int64

// SOCKS5 reply codes used by the UDP path.
const (
	socksRepOK         = 0x00
	socksRepFailure    = 0x01
	socksRepNotAllowed = 0x02
	socksRepNoCommand  = 0x07
)

// udpRules hooks into go-socks5, which answers UDP ASSOCIATE with "command
// not supported": the library asks its rule set before refusing, and that
// call is where the association is served.
type udpRules struct {
	serve func()
	done  bool
}

func (u *udpRules) Allow(ctx context.Context, req *socks5.Request) (context.Context, bool) {
	if req.Command != socks5.AssociateCommand {
		return ctx, true
	}
	u.done = true
	u.serve()
	// The association is over and the client connection closed; the reply
	// the library writes next goes nowhere.
	return ctx, false
}

// writeSocksReply sends a SOCKS5 reply carrying addr (nil = 0.0.0.0:0).
func writeSocksReply(conn net.Conn, rep byte, addr *net.UDPAddr) error {
	host, port := "0.0.0.0", 0
	if addr != nil {
		host, port = addr.IP.String(), addr.Port
	}
	msg := append([]byte{0x05, rep, 0x00}, buildSOCKS5Addr(host, port)...)
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Write(msg)
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

// readSOCKS5BoundAddr reads a SOCKS5 reply and returns its bound address.
func readSOCKS5BoundAddr(conn net.Conn) (string, int, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", 0, err
	}
	if head[1] != 0x00 {
		return "", 0, fmt.Errorf("socks5 udp associate refused: code=%d", head[1])
	}
	var host string
	switch head[3] {
	case 0x01, 0x04:
		n := 4
		if head[3] == 0x04 {
			n = 16
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", 0, err
		}
		host = net.IP(b).String()
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return "", 0, err
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", 0, err
		}
		host = string(b)
	default:
		return "", 0, fmt.Errorf("unknown ATYP in reply: %d", head[3])
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(conn, pb); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(pb)), nil
}

// socks5UDPAssociate asks the upstream proxy for a UDP relay. The returned
// TCP connection must stay open for as long as the relay is used. The proxy
// is spoken to as SOCKS5 whatever its configured type: providers such as
// 9HTTP serve HTTP and SOCKS5 on the same port.
func socks5UDPAssociate(ctx context.Context, proxy config.ProxyEntry) (net.Conn, *net.UDPAddr, error) {
	d := net.Dialer{Timeout: proxyDialTimeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(proxy.Host, strconv.Itoa(proxy.Port)))
	if err != nil {
		return nil, nil, fmt.Errorf("dial socks5 proxy: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(proxyDialTimeout))
	if err := socks5Greet(conn, proxy); err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("upstream socks5 greeting: %w", err)
	}
	if _, err := conn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		conn.Close()
		return nil, nil, err
	}
	host, port, err := readSOCKS5BoundAddr(conn)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		// "Use the address you reached me at."
		host = proxy.Host
	}
	relay, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("resolve upstream udp relay: %w", err)
	}
	return conn, relay, nil
}

// udpDatagramDest returns the destination named in a SOCKS5 UDP datagram
// header ("" when the header is malformed).
func udpDatagramDest(p []byte) (host, port string) {
	if len(p) < 4 {
		return "", ""
	}
	var end int
	switch p[3] {
	case 0x01:
		end = 8
		if len(p) < end+2 {
			return "", ""
		}
		host = net.IP(p[4:8]).String()
	case 0x04:
		end = 20
		if len(p) < end+2 {
			return "", ""
		}
		host = net.IP(p[4:20]).String()
	case 0x03:
		if len(p) < 5 {
			return "", ""
		}
		end = 5 + int(p[4])
		if len(p) < end+2 {
			return "", ""
		}
		host = string(p[5:end])
	default:
		return "", ""
	}
	return host, strconv.Itoa(int(binary.BigEndian.Uint16(p[end : end+2])))
}

// serveUDPAssociate answers a client's UDP ASSOCIATE and relays its
// datagrams through the upstream proxy's own UDP relay until the client's
// TCP connection (or the upstream's) closes. Datagrams never leave from
// this server directly: no rule and no direct domain applies to UDP.
//
// The SOCKS5 UDP header is the same on both legs, so datagrams are passed
// on untouched.
func (h *Socks5Handler) serveUDPAssociate(ctx context.Context, clientConn net.Conn, proxy config.ProxyEntry, clientIP string, allowed bool, result *Socks5Result) error {
	result.UDP = true
	result.RouteType = "proxy"
	if !allowed {
		_ = writeSocksReply(clientConn, socksRepNoCommand, nil)
		return fmt.Errorf("udp is off for this group")
	}
	if udpAssociations.Add(1) > maxUDPAssociations {
		udpAssociations.Add(-1)
		_ = writeSocksReply(clientConn, socksRepFailure, nil)
		return fmt.Errorf("too many udp associations")
	}
	defer udpAssociations.Add(-1)

	ctrl, relay, err := socks5UDPAssociate(ctx, proxy)
	if err != nil {
		_ = writeSocksReply(clientConn, socksRepFailure, nil)
		return fmt.Errorf("upstream udp associate: %w", err)
	}
	defer ctrl.Close()

	up, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		_ = writeSocksReply(clientConn, socksRepFailure, nil)
		return fmt.Errorf("open upstream udp: %w", err)
	}
	defer up.Close()

	// The client is told to send its datagrams to the address it reached
	// this server at, on a port of this association's own.
	var localIP net.IP
	if ta, ok := clientConn.LocalAddr().(*net.TCPAddr); ok {
		localIP = ta.IP
	}
	cl, err := net.ListenUDP("udp", &net.UDPAddr{IP: localIP})
	if err != nil {
		_ = writeSocksReply(clientConn, socksRepFailure, nil)
		return fmt.Errorf("open client udp: %w", err)
	}
	defer cl.Close()

	if err := writeSocksReply(clientConn, socksRepOK, cl.LocalAddr().(*net.UDPAddr)); err != nil {
		return err
	}

	want := net.ParseIP(clientIP)
	var (
		clientAddr atomic.Pointer[net.UDPAddr]
		lastActive atomic.Int64
		sent, recv atomic.Int64
		destOnce   sync.Once
		stopOnce   sync.Once
		wg         sync.WaitGroup
	)
	lastActive.Store(time.Now().UnixNano())
	stopped := make(chan struct{})
	stop := func() {
		stopOnce.Do(func() {
			close(stopped)
			cl.Close()
			up.Close()
			ctrl.Close()
			clientConn.Close()
		})
	}

	wg.Add(4)
	// client -> upstream relay
	go func() {
		defer wg.Done()
		defer stop()
		buf := make([]byte, 65535)
		for {
			n, src, err := cl.ReadFromUDP(buf)
			if err != nil {
				return
			}
			// Only the host that opened the association may use it.
			if want != nil && !src.IP.Equal(want) {
				continue
			}
			if n < 10 {
				continue
			}
			clientAddr.Store(src)
			destOnce.Do(func() { result.DestHost, result.DestPort = udpDatagramDest(buf[:n]) })
			if _, err := up.Write(buf[:n]); err != nil {
				return
			}
			sent.Add(int64(n))
			lastActive.Store(time.Now().UnixNano())
		}
	}()
	// upstream relay -> client
	go func() {
		defer wg.Done()
		defer stop()
		buf := make([]byte, 65535)
		for {
			n, err := up.Read(buf)
			if err != nil {
				return
			}
			dst := clientAddr.Load()
			if dst == nil {
				continue
			}
			if _, err := cl.WriteToUDP(buf[:n], dst); err != nil {
				return
			}
			recv.Add(int64(n))
			lastActive.Store(time.Now().UnixNano())
		}
	}()
	// The association lives as long as both TCP connections do.
	go func() {
		defer wg.Done()
		defer stop()
		_, _ = io.Copy(io.Discard, clientConn)
	}()
	go func() {
		defer wg.Done()
		defer stop()
		_, _ = io.Copy(io.Discard, ctrl)
	}()

	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
loop:
	for {
		select {
		case <-stopped:
			break loop
		case <-ctx.Done():
			break loop
		case <-tick.C:
			if time.Since(time.Unix(0, lastActive.Load())) > udpIdleTimeout {
				break loop
			}
		}
	}
	stop()
	wg.Wait()
	result.BytesSent = sent.Load()
	result.BytesRecv = recv.Load()
	return nil
}
