package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	chunkSize    = 131072 // 128 KB pooled read/write buffers
	tcpBufSize   = 524288 // 512 KB SO_RCVBUF / SO_SNDBUF
	dnsCacheTTL  = 60 * time.Second
	dialTimeout  = 12 * time.Second
	maxDNSEntries = 2048
)

var (
	port        = envOr("PORT", "7860")
	token       = strings.TrimSpace(envOr("TOKEN", "mtc2026secret"))
	proxyHost   = strings.TrimSpace(os.Getenv("PROXY_HOST"))
	proxyPort   = strings.TrimSpace(os.Getenv("PROXY_PORT"))
	proxyUser   = strings.TrimSpace(os.Getenv("PROXY_USER"))
	proxyPass   = strings.TrimSpace(os.Getenv("PROXY_PASS"))
	forceDirect = strings.EqualFold(strings.TrimSpace(os.Getenv("DIRECT_MODE")), "true")
)

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, chunkSize)
		return &b
	},
}

var wsWritePool = sync.Pool{}

var upgrader = websocket.Upgrader{
	ReadBufferSize:    chunkSize,
	WriteBufferSize:   chunkSize,
	WriteBufferPool:   &wsWritePool,
	EnableCompression: false,
	CheckOrigin:       func(r *http.Request) bool { return true },
}

type dnsEntry struct {
	ip  string
	exp time.Time
}

var (
	dnsMu    sync.RWMutex
	dnsCache = make(map[string]dnsEntry, 256)
)

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func resolveFastIPv4(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	now := time.Now()
	dnsMu.RLock()
	if e, ok := dnsCache[host]; ok && now.Before(e.exp) {
		dnsMu.RUnlock()
		return e.ip
	}
	dnsMu.RUnlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err == nil && len(ips) > 0 {
		ipStr := ips[0].String()
		dnsMu.Lock()
		if len(dnsCache) >= maxDNSEntries {
			clear(dnsCache)
		}
		dnsCache[host] = dnsEntry{ip: ipStr, exp: now.Add(dnsCacheTTL)}
		dnsMu.Unlock()
		return ipStr
	}
	return host
}

func tuneTCP(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetReadBuffer(tcpBufSize)
		_ = tc.SetWriteBuffer(tcpBufSize)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
}

func dialDirect(targetHost, targetPort string) (net.Conn, io.Reader, error) {
	ip := resolveFastIPv4(targetHost)
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(ip, targetPort))
	if err != nil {
		return nil, nil, err
	}
	tuneTCP(conn)
	return conn, conn, nil
}

func dialViaProxy(targetHost, targetPort string) (net.Conn, io.Reader, error) {
	ip := resolveFastIPv4(proxyHost)
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(ip, proxyPort))
	if err != nil {
		return nil, nil, err
	}
	tuneTCP(conn)

	dest := net.JoinHostPort(targetHost, targetPort)
	var sb strings.Builder
	sb.WriteString("CONNECT ")
	sb.WriteString(dest)
	sb.WriteString(" HTTP/1.1\r\nHost: ")
	sb.WriteString(dest)
	sb.WriteString("\r\n")
	if proxyUser != "" {
		auth := base64.StdEncoding.EncodeToString([]byte(proxyUser + ":" + proxyPass))
		sb.WriteString("Proxy-Authorization: Basic ")
		sb.WriteString(auth)
		sb.WriteString("\r\n")
	}
	sb.WriteString("Proxy-Connection: Keep-Alive\r\n\r\n")

	_ = conn.SetDeadline(time.Now().Add(dialTimeout))
	if _, err := io.WriteString(conn, sb.String()); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	br := bufio.NewReaderSize(conn, 8192)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if !strings.Contains(statusLine, " 200") {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("proxy rejected: %s", strings.TrimSpace(statusLine))
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	_ = conn.SetDeadline(time.Time{})

	// Preserve any bytes already buffered in br after \r\n\r\n
	var reader io.Reader = conn
	if br.Buffered() > 0 {
		reader = br
	}
	return conn, reader, nil
}

func reqHost(r *http.Request) string {
	h := r.Header.Get("X-Forwarded-Host")
	if h == "" {
		h = r.Host
	}
	if idx := strings.IndexByte(h, ','); idx >= 0 {
		h = h[:idx]
	}
	return strings.TrimSpace(h)
}

func handleRelayWS(w http.ResponseWriter, r *http.Request) {
	reqTok := strings.TrimSpace(r.Header.Get("X-Mtc-Token"))
	targetHost := strings.TrimSpace(r.Header.Get("X-Target-Host"))
	targetPortStr := strings.TrimSpace(r.Header.Get("X-Target-Port"))
	targetPortNum, err := strconv.Atoi(targetPortStr)

	isDirectTok := reqTok == token+"-direct"
	isNormalTok := reqTok == token
	useDirect := isDirectTok || forceDirect || proxyHost == "" || proxyPort == ""

	if (!isDirectTok && !isNormalTok) || targetHost == "" || err != nil || targetPortNum < 1 || targetPortNum > 65535 {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	tuneTCP(ws.UnderlyingConn())
	ws.SetReadLimit(0)

	var (
		remote    net.Conn
		remoteRdr io.Reader
	)
	if useDirect {
		remote, remoteRdr, err = dialDirect(targetHost, targetPortStr)
	} else {
		remote, remoteRdr, err = dialViaProxy(targetHost, targetPortStr)
	}
	if err != nil {
		_ = ws.Close()
		return
	}

	var closeOnce sync.Once
	closeAll := func() {
		closeOnce.Do(func() {
			_ = remote.Close()
			_ = ws.Close()
		})
	}
	defer closeAll()

	done := make(chan struct{})

	// Goroutine 1: Remote TCP -> WebSocket Binary Frames (zero-alloc pooled 128KB buffer)
	go func() {
		defer close(done)
		defer closeAll()
		bp := bufPool.Get().(*[]byte)
		defer bufPool.Put(bp)
		buf := *bp
		for {
			n, rerr := remoteRdr.Read(buf)
			if n > 0 {
				if werr := ws.WriteMessage(websocket.BinaryMessage, buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	// Current goroutine: WebSocket Binary Frames -> Remote TCP (streaming NextReader + pooled buffer)
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp
	for {
		mt, rdr, rerr := ws.NextReader()
		if rerr != nil {
			break
		}
		if mt != websocket.BinaryMessage && mt != websocket.TextMessage {
			continue
		}
		if _, cerr := io.CopyBuffer(remote, rdr, buf); cerr != nil {
			break
		}
	}

	closeAll()
	<-done
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			handleRelayWS(w, r)
			return
		}

		host := reqHost(r)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")

		switch r.URL.Path {
		case "/" + token:
			_, _ = fmt.Fprintf(w, "mtc-cf://%s@%s:443#MTC-Railway-ProxyPorts", token, host)
		case "/" + token + "/direct":
			_, _ = fmt.Fprintf(w, "mtc-cf://%s-direct@%s:443#MTC-Railway-SG-FullSpeed", token, host)
		case "/" + token + "/test":
			if proxyHost == "" || proxyPort == "" {
				_, _ = io.WriteString(w, "GO NATIVE DIRECT MODE READY (100% Railway Server Full Speed)")
				return
			}
			conn, rdr, err := dialViaProxy("ipv4.icanhazip.com", "80")
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = fmt.Fprintf(w, "PROXYPORTS TEST FAILED: %v", err)
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: ipv4.icanhazip.com\r\nConnection: close\r\n\r\n")
			body, _ := io.ReadAll(io.LimitReader(rdr, 4096))
			_, _ = fmt.Fprintf(w, "GO NATIVE PROXYPORTS TEST OK:\n%s", string(body))
		default:
			_, _ = io.WriteString(w, "MTC Go Native Max-Speed Relay Ready")
		}
	})

	srv := &http.Server{
		Addr:              "0.0.0.0:" + port,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("MTC Go Native Max-Speed Relay listening on :%s", port)
	log.Fatal(srv.ListenAndServe())
}
