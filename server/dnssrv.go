package main

import (
	"net"
	"regexp"
	"strings"

	"github.com/miekg/dns"
)

// tokenLabel 匹配 "<token>-<n>" 或单独的 "<token>"。客户端生成 20 位 [a-z0-9]。
var tokenLabel = regexp.MustCompile(`^([a-z0-9]{8,64})(?:-[0-9]{1,4})?$`)

// DNSHandler 是 zone（例如 d.example.com）的权威服务器。
type DNSHandler struct {
	Zone       string // 小写、以点结尾
	IP4        net.IP
	IP6        net.IP   // 可为空：AAAA 返回 NODATA
	NS         []string // 以点结尾
	Hostmaster string   // SOA 邮箱，以点结尾
	Store      *Store
	TXT        *TXTStore
}

const zoneTTL = 300

func (h *DNSHandler) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	m := h.answer(req, remoteIP(w.RemoteAddr()))
	if _, isUDP := w.RemoteAddr().(*net.UDPAddr); isUDP {
		size := uint16(dns.MinMsgSize)
		if o := req.IsEdns0(); o != nil && o.UDPSize() > size {
			size = o.UDPSize()
		}
		m.Truncate(int(size))
	}
	_ = w.WriteMsg(m)
}

func (h *DNSHandler) answer(req *dns.Msg, from string) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = true
	m.RecursionAvailable = false
	if o := req.IsEdns0(); o != nil {
		m.SetEdns0(1232, false)
	}
	if req.Opcode != dns.OpcodeQuery || len(req.Question) != 1 {
		m.SetRcode(req, dns.RcodeNotImplemented)
		m.Authoritative = false
		return m
	}
	q := req.Question[0]
	name := strings.ToLower(q.Name) // 解析器可能做 0x20 大小写随机化
	if !dns.IsSubDomain(h.Zone, name) {
		m.SetRcode(req, dns.RcodeRefused)
		m.Authoritative = false
		return m
	}

	sub := strings.TrimSuffix(strings.TrimSuffix(name, h.Zone), ".")
	if sub != "" && !strings.Contains(sub, ".") {
		if t := tokenLabel.FindStringSubmatch(sub); t != nil {
			// 任何类型的查询都记（Chromium 会先查 HTTPS/type65，有的系统只查 AAAA）
			h.Store.Record(t[1], from, ecsSubnet(req))
		}
	}

	ttl := uint32(zoneTTL)
	if sub != "" {
		ttl = 0 // 随机子域名不让解析器缓存
	}
	hdr := func(t uint16, ttl uint32) dns.RR_Header {
		return dns.RR_Header{Name: q.Name, Rrtype: t, Class: dns.ClassINET, Ttl: ttl}
	}

	switch {
	case strings.HasPrefix(sub, "_acme-challenge"):
		vals := h.TXT.Get(name)
		if q.Qtype == dns.TypeTXT || q.Qtype == dns.TypeANY {
			for _, v := range vals {
				m.Answer = append(m.Answer, &dns.TXT{Hdr: hdr(dns.TypeTXT, 0), Txt: []string{v}})
			}
		}
		if len(vals) == 0 {
			m.Rcode = dns.RcodeNameError
		}
	case q.Qtype == dns.TypeA || q.Qtype == dns.TypeANY:
		m.Answer = append(m.Answer, &dns.A{Hdr: hdr(dns.TypeA, ttl), A: h.IP4})
	case q.Qtype == dns.TypeAAAA && h.IP6 != nil:
		m.Answer = append(m.Answer, &dns.AAAA{Hdr: hdr(dns.TypeAAAA, ttl), AAAA: h.IP6})
	case q.Qtype == dns.TypeNS && sub == "":
		for _, ns := range h.NS {
			m.Answer = append(m.Answer, &dns.NS{Hdr: hdr(dns.TypeNS, zoneTTL), Ns: ns})
		}
	case q.Qtype == dns.TypeSOA && sub == "":
		m.Answer = append(m.Answer, h.soa())
	}
	if len(m.Answer) == 0 {
		m.Ns = append(m.Ns, h.soa()) // NODATA / NXDOMAIN 带上 SOA，供负缓存
	}
	return m
}

func (h *DNSHandler) soa() dns.RR {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: h.Zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: zoneTTL},
		Ns:      h.NS[0],
		Mbox:    h.Hostmaster,
		Serial:  2026121701,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		Minttl:  0, // 负缓存 0 秒：同一 token 的后续查询也要能到达这里
	}
}

// ecsSubnet 取出 EDNS Client Subnet，例如 "203.0.113.0/24"。
func ecsSubnet(req *dns.Msg) string {
	o := req.IsEdns0()
	if o == nil {
		return ""
	}
	for _, opt := range o.Option {
		if e, ok := opt.(*dns.EDNS0_SUBNET); ok && e.SourceNetmask > 0 {
			n := net.IPNet{IP: e.Address, Mask: net.CIDRMask(int(e.SourceNetmask), len(e.Address)*8)}
			if e.Family == 1 {
				n.IP = e.Address.To4()
				n.Mask = net.CIDRMask(int(e.SourceNetmask), 32)
			}
			if n.IP == nil {
				return ""
			}
			return (&net.IPNet{IP: n.IP.Mask(n.Mask), Mask: n.Mask}).String()
		}
	}
	return ""
}

func remoteIP(a net.Addr) string {
	switch v := a.(type) {
	case *net.UDPAddr:
		return normIP(v.IP)
	case *net.TCPAddr:
		return normIP(v.IP)
	}
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return host
}

func normIP(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}
