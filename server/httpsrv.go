package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// 1x1 透明 GIF
var pixelGIF = []byte{
	0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
	0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
}

// publicHandler：/api/dns/result/{token}、/pixel.gif、/ip、/healthz。任何 Host 都能访问。
func publicHandler(store *Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/dns/result/{token}", func(w http.ResponseWriter, r *http.Request) {
		token := strings.ToLower(r.PathValue("token"))
		if !tokenLabel.MatchString(token) || strings.Contains(token, "-") {
			http.Error(w, `{"error":"bad token"}`, http.StatusBadRequest)
			return
		}
		noStore(w)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		_ = json.NewEncoder(w).Encode(store.Get(token))
	})
	mux.HandleFunc("GET /pixel.gif", func(w http.ResponseWriter, r *http.Request) {
		noStore(w)
		w.Header().Set("Content-Type", "image/gif")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		_, _ = w.Write(pixelGIF)
	})
	mux.HandleFunc("GET /ip", func(w http.ResponseWriter, r *http.Request) {
		noStore(w)
		ip := clientIP(r)
		if r.URL.Query().Get("format") == "json" || strings.Contains(r.Header.Get("Accept"), "application/json") {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"ip": ip})
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(ip + "\n"))
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}

// clientIP 取调用方 IP。只有请求来自本机（前面套了本机反向代理）时才信任 X-Forwarded-For。
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if p := net.ParseIP(strings.TrimSpace(strings.Split(xff, ",")[0])); p != nil {
				return normIP(p)
			}
		}
	}
	if ip == nil {
		return host
	}
	return normIP(ip)
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
}

// adminHandler 只监听 127.0.0.1，给 certbot 钩子写/删 DNS-01 的 TXT 记录：
//
//	POST   /acme/txt?name=_acme-challenge.d.example.com&value=xxx
//	DELETE /acme/txt?name=...&value=xxx
func adminHandler(zone string, txt *TXTStore) http.Handler {
	mux := http.NewServeMux()
	h := func(w http.ResponseWriter, r *http.Request) {
		name := dns.Fqdn(strings.ToLower(r.FormValue("name")))
		value := r.FormValue("value")
		if !strings.HasPrefix(name, "_acme-challenge.") || !dns.IsSubDomain(zone, name) || value == "" {
			http.Error(w, "name 必须是 _acme-challenge.<zone>，value 不能为空", http.StatusBadRequest)
			return
		}
		if r.Method == http.MethodPost {
			txt.Add(name, value)
		} else {
			txt.Remove(name, value)
		}
		_, _ = w.Write([]byte("ok\n"))
	}
	mux.HandleFunc("POST /acme/txt", h)
	mux.HandleFunc("DELETE /acme/txt", h)
	return mux
}

// certReloader 读取证书文件，文件变了（certbot 续期后）自动换上新证书，不用重启。
type certReloader struct {
	certFile, keyFile string
	mu                sync.Mutex
	cert              *tls.Certificate
	mtime             time.Time
	checked           time.Time
}

func (c *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cert != nil && time.Since(c.checked) < time.Minute {
		return c.cert, nil
	}
	c.checked = time.Now()
	st, err := os.Stat(c.certFile)
	if err != nil {
		if c.cert != nil {
			return c.cert, nil
		}
		return nil, errors.New("证书还没有申请：" + err.Error())
	}
	if c.cert == nil || !st.ModTime().Equal(c.mtime) {
		cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
		if err != nil {
			if c.cert != nil {
				return c.cert, nil // 续期写到一半时继续用旧证书
			}
			return nil, err
		}
		c.cert, c.mtime = &cert, st.ModTime()
	}
	return c.cert, nil
}
