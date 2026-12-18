// puregate-probe：PureGate 自建检测服务。
//
//   - 权威 DNS：负责一个子域（例如 d.example.com），记录每个随机 token 是哪些递归解析器来查的
//   - HTTP(S)：/api/dns/result/{token}、/pixel.gif、/ip、/healthz
//   - STUN：UDP 3478 回显 UDP 出口地址
//
// 部署步骤见 README.md。
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

func main() {
	var (
		zone       = flag.String("zone", "", "负责的子域，例如 d.example.com（必填）")
		ip4        = flag.String("ip4", "", "本机公网 IPv4，所有 A 查询都回应它（必填）")
		ip6        = flag.String("ip6", "", "本机公网 IPv6（可选，留空则 AAAA 返回无记录）")
		nsList     = flag.String("ns", "", "本子域的 NS 主机名，逗号分隔，例如 ns1.example.com（必填，要与上级域名里设的 NS 一致）")
		hostmaster = flag.String("hostmaster", "", "SOA 联系邮箱（可选，默认 hostmaster.<zone>）")
		dnsAddr    = flag.String("dns", ":53", "DNS 监听地址（UDP + TCP）")
		httpAddr   = flag.String("http", "", "明文 HTTP 监听地址（可选，例如 :80；本地测试用）")
		httpsAddr  = flag.String("https", ":443", "HTTPS 监听地址（需要 -cert/-key；留空关闭）")
		certFile   = flag.String("cert", "", "证书（fullchain.pem），覆盖 <zone> 和 *.<zone>")
		keyFile    = flag.String("key", "", "私钥（privkey.pem）")
		stunAddr   = flag.String("stun", ":3478", "STUN 监听地址（UDP；留空关闭）")
		adminAddr  = flag.String("admin", "127.0.0.1:8053", "本机管理接口（certbot 钩子写 TXT 用；留空关闭）")
		ttl        = flag.Duration("ttl", 2*time.Minute, "每个 token 的记录保留多久")
		maxTokens  = flag.Int("max-tokens", 100000, "最多同时保留多少个 token")
	)
	flag.Parse()

	h, err := buildHandler(*zone, *ip4, *ip6, *nsList, *hostmaster, *ttl, *maxTokens)
	if err != nil {
		fmt.Fprintln(os.Stderr, "参数错误：", err)
		flag.Usage()
		os.Exit(2)
	}
	if !isLoopbackAddr(*adminAddr) && *adminAddr != "" {
		log.Fatalf("-admin 只能监听本机地址（127.0.0.1 / ::1），当前为 %s", *adminAddr)
	}

	go func() {
		for range time.Tick(30 * time.Second) {
			h.Store.Sweep()
		}
	}()

	for _, netw := range []string{"udp", "tcp"} {
		srv := &dns.Server{Addr: *dnsAddr, Net: netw, Handler: h, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
		started := make(chan error, 1)
		srv.NotifyStartedFunc = func() { started <- nil }
		go func() { started <- srv.ListenAndServe() }()
		if err := <-started; err != nil {
			log.Fatalf("DNS 监听 %s %s 失败：%v（53 端口被 systemd-resolved 占用？见 README）", netw, *dnsAddr, err)
		}
		log.Printf("DNS 监听 %s %s，负责 %s", netw, *dnsAddr, h.Zone)
	}

	pub := publicHandler(h.Store)
	if *httpAddr != "" {
		go serveHTTP(&http.Server{Addr: *httpAddr, Handler: pub}, false)
	}
	if *httpsAddr != "" {
		if *certFile == "" || *keyFile == "" {
			log.Printf("未指定 -cert/-key，HTTPS 不启动")
		} else {
			cr := &certReloader{certFile: *certFile, keyFile: *keyFile}
			if _, err := cr.GetCertificate(nil); err != nil {
				log.Printf("警告：%v（HTTPS 先启动，证书文件出现后自动生效）", err)
			}
			go serveHTTP(&http.Server{Addr: *httpsAddr, Handler: pub, TLSConfig: &tls.Config{GetCertificate: cr.GetCertificate, MinVersion: tls.VersionTLS12}}, true)
		}
	}
	if *adminAddr != "" {
		go serveHTTP(&http.Server{Addr: *adminAddr, Handler: adminHandler(h.Zone, h.TXT)}, false)
	}
	if *stunAddr != "" {
		if err := serveSTUN(*stunAddr); err != nil {
			log.Fatalf("STUN 监听 %s 失败：%v", *stunAddr, err)
		}
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Printf("退出")
}

func buildHandler(zone, ip4, ip6, nsList, hostmaster string, ttl time.Duration, maxTokens int) (*DNSHandler, error) {
	if zone == "" || ip4 == "" || nsList == "" {
		return nil, fmt.Errorf("-zone、-ip4、-ns 都必须填写")
	}
	h := &DNSHandler{Zone: dns.Fqdn(strings.ToLower(zone)), Store: NewStore(ttl, maxTokens), TXT: NewTXTStore()}
	if _, ok := dns.IsDomainName(h.Zone); !ok {
		return nil, fmt.Errorf("-zone %q 不是合法域名", zone)
	}
	if h.IP4 = net.ParseIP(ip4).To4(); h.IP4 == nil {
		return nil, fmt.Errorf("-ip4 %q 不是 IPv4 地址", ip4)
	}
	if ip6 != "" {
		if h.IP6 = net.ParseIP(ip6); h.IP6 == nil || h.IP6.To4() != nil {
			return nil, fmt.Errorf("-ip6 %q 不是 IPv6 地址", ip6)
		}
	}
	for _, n := range strings.Split(nsList, ",") {
		if n = strings.TrimSpace(n); n != "" {
			h.NS = append(h.NS, dns.Fqdn(strings.ToLower(n)))
		}
	}
	if len(h.NS) == 0 {
		return nil, fmt.Errorf("-ns 为空")
	}
	h.Hostmaster = "hostmaster." + h.Zone
	if hostmaster != "" {
		h.Hostmaster = dns.Fqdn(strings.Replace(hostmaster, "@", ".", 1))
	}
	return h, nil
}

func serveHTTP(s *http.Server, tlsOn bool) {
	s.ReadHeaderTimeout = 5 * time.Second
	s.IdleTimeout = 60 * time.Second
	scheme := "HTTP"
	if tlsOn {
		scheme = "HTTPS"
	}
	log.Printf("%s 监听 %s", scheme, s.Addr)
	var err error
	if tlsOn {
		err = s.ListenAndServeTLS("", "")
	} else {
		err = s.ListenAndServe()
	}
	log.Fatalf("%s 监听 %s 失败：%v", scheme, s.Addr, err)
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
