package main

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func testHandler(t *testing.T) *DNSHandler {
	t.Helper()
	h, err := buildHandler("D.Example.com", "203.0.113.10", "2001:db8::10", "ns1.example.com,ns2.example.com", "", 2*time.Minute, 1000)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func query(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	return m
}

func TestTokenRecordedAndAnswered(t *testing.T) {
	h := testHandler(t)
	// 0x20 大小写随机化也要能认出 token
	r := h.answer(query("AbCdEfGh1234567890xy-1.d.EXAMPLE.com.", dns.TypeA), "8.8.8.8")
	if r.Rcode != dns.RcodeSuccess || !r.Authoritative || len(r.Answer) != 1 {
		t.Fatalf("bad reply: %v", r)
	}
	if a := r.Answer[0].(*dns.A); !a.A.Equal(net.ParseIP("203.0.113.10")) || a.Hdr.Ttl != 0 || a.Hdr.Name != "AbCdEfGh1234567890xy-1.d.EXAMPLE.com." {
		t.Fatalf("bad A: %v", a)
	}
	h.answer(query("abcdefgh1234567890xy-2.d.example.com.", dns.TypeAAAA), "1.1.1.1")
	h.answer(query("abcdefgh1234567890xy-2.d.example.com.", dns.TypeHTTPS), "8.8.8.8") // 重复的解析器去重
	got := h.Store.Get("abcdefgh1234567890xy").DNSServers
	if strings.Join(got, ",") != "8.8.8.8,1.1.1.1" {
		t.Fatalf("resolvers = %v", got)
	}
}

func TestAAAAAndNodata(t *testing.T) {
	h := testHandler(t)
	r := h.answer(query("tokentoken-1.d.example.com.", dns.TypeAAAA), "9.9.9.9")
	if len(r.Answer) != 1 || !r.Answer[0].(*dns.AAAA).AAAA.Equal(net.ParseIP("2001:db8::10")) {
		t.Fatalf("bad AAAA: %v", r)
	}
	h.IP6 = nil
	r = h.answer(query("tokentoken-1.d.example.com.", dns.TypeAAAA), "9.9.9.9")
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 || len(r.Ns) != 1 {
		t.Fatalf("want NODATA with SOA: %v", r)
	}
}

func TestOutOfZoneRefusedAndApex(t *testing.T) {
	h := testHandler(t)
	if r := h.answer(query("example.org.", dns.TypeA), "8.8.8.8"); r.Rcode != dns.RcodeRefused {
		t.Fatalf("want REFUSED, got %v", r.Rcode)
	}
	if r := h.answer(query("xd.example.com.", dns.TypeA), "8.8.8.8"); r.Rcode != dns.RcodeRefused {
		t.Fatalf("suffix trick must be refused, got %v", r.Rcode)
	}
	r := h.answer(query("d.example.com.", dns.TypeNS), "8.8.8.8")
	if len(r.Answer) != 2 || r.Answer[0].(*dns.NS).Ns != "ns1.example.com." {
		t.Fatalf("bad NS: %v", r)
	}
	r = h.answer(query("d.example.com.", dns.TypeA), "8.8.8.8")
	if len(r.Answer) != 1 || r.Answer[0].Header().Ttl != zoneTTL {
		t.Fatalf("bad apex A: %v", r)
	}
	if h.Store.Len() != 0 {
		t.Fatal("apex / out-of-zone queries must not create tokens")
	}
}

func TestACMETXT(t *testing.T) {
	h := testHandler(t)
	name := "_acme-challenge.d.example.com."
	if r := h.answer(query(name, dns.TypeTXT), "8.8.8.8"); r.Rcode != dns.RcodeNameError {
		t.Fatalf("want NXDOMAIN before hook ran, got %v", r)
	}
	admin := adminHandler(h.Zone, h.TXT)
	for _, v := range []string{"val-apex", "val-wild"} {
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, httptest.NewRequest("POST", "/acme/txt?"+url.Values{"name": {"_acme-challenge.d.example.com"}, "value": {v}}.Encode(), nil))
		if rec.Code != 200 {
			t.Fatalf("admin add: %d %s", rec.Code, rec.Body)
		}
	}
	r := h.answer(query("_ACME-challenge.d.example.com.", dns.TypeTXT), "8.8.8.8")
	if len(r.Answer) != 2 {
		t.Fatalf("want 2 TXT, got %v", r)
	}
	rec := httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest("DELETE", "/acme/txt?name=_acme-challenge.d.example.com&value=val-apex", nil))
	if got := h.TXT.Get(name); len(got) != 1 || got[0] != "val-wild" {
		t.Fatalf("after delete: %v", got)
	}
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest("POST", "/acme/txt?name=_acme-challenge.example.com&value=x", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatal("names outside the zone must be rejected")
	}
}

func TestECS(t *testing.T) {
	h := testHandler(t)
	m := query("ecstoken01-1.d.example.com.", dns.TypeA)
	o := new(dns.OPT)
	o.Hdr.Name, o.Hdr.Rrtype = ".", dns.TypeOPT
	o.Option = append(o.Option, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("198.51.100.77").To4()})
	m.Extra = append(m.Extra, o)
	h.answer(m, "74.125.0.1")
	res := h.Store.Get("ecstoken01")
	if len(res.ClientSubnets) != 1 || res.ClientSubnets[0] != "198.51.100.0/24" {
		t.Fatalf("subnets = %v", res.ClientSubnets)
	}
}

func TestStoreExpiry(t *testing.T) {
	s := NewStore(2*time.Minute, 2)
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	s.Record("aaaaaaaa", "1.1.1.1", "")
	s.Record("bbbbbbbb", "1.1.1.1", "")
	s.Record("cccccccc", "1.1.1.1", "") // 表满，丢弃
	if len(s.Get("cccccccc").DNSServers) != 0 {
		t.Fatal("over capacity token must be dropped")
	}
	now = now.Add(3 * time.Minute)
	if len(s.Get("aaaaaaaa").DNSServers) != 0 {
		t.Fatal("expired token still returned")
	}
	s.Record("cccccccc", "8.8.8.8", "") // 满了先清理过期的
	if got := s.Get("cccccccc").DNSServers; len(got) != 1 || s.Len() != 1 {
		t.Fatalf("after sweep: %v len=%d", got, s.Len())
	}
}

func TestResultAPI(t *testing.T) {
	h := testHandler(t)
	h.Store.Record("abcdefgh12", "8.8.4.4", "")
	srv := publicHandler(h.Store)

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/dns/result/ABCDEFGH12", nil))
	var got struct {
		DNSServers []string `json:"dns_servers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.DNSServers) != 1 || got.DNSServers[0] != "8.8.4.4" {
		t.Fatalf("result: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/dns/result/unknowntoken", nil))
	if strings.TrimSpace(rec.Body.String()) != `{"dns_servers":[],"client_subnets":[]}` {
		t.Fatalf("empty result must be an empty array, got %s", rec.Body)
	}

	rec = httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://whatever-1.d.example.com/pixel.gif", nil)
	srv.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/gif" || len(rec.Body.Bytes()) != len(pixelGIF) {
		t.Fatalf("pixel: %d %v", rec.Code, rec.Header())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/ip", nil)
	req.RemoteAddr = "192.0.2.5:4444"
	req.Header.Set("X-Forwarded-For", "6.6.6.6") // 非本机来源，不信任
	srv.ServeHTTP(rec, req)
	if strings.TrimSpace(rec.Body.String()) != "192.0.2.5" {
		t.Fatalf("ip: %q", rec.Body)
	}
}

func TestSTUN(t *testing.T) {
	txid := []byte("123456789012")
	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req[0:2], 0x0001)
	binary.BigEndian.PutUint32(req[4:8], stunMagic)
	copy(req[8:], txid)
	from := &net.UDPAddr{IP: net.ParseIP("198.51.100.9"), Port: 54321}
	resp := stunResponse(req, from)
	if resp == nil || binary.BigEndian.Uint16(resp[0:2]) != 0x0101 || string(resp[8:20]) != string(txid) {
		t.Fatalf("bad response header: %x", resp)
	}
	// 按客户端 src-tauri/src/detect/stun.rs 的方式解析
	if binary.BigEndian.Uint16(resp[20:22]) != 0x0020 {
		t.Fatalf("want XOR-MAPPED-ADDRESS, got %x", resp[20:22])
	}
	v := resp[24:]
	ip := net.IP(make([]byte, 4))
	binary.BigEndian.PutUint32(ip, binary.BigEndian.Uint32(v[4:8])^stunMagic)
	port := binary.BigEndian.Uint16(v[2:4]) ^ uint16(stunMagic>>16)
	if !ip.Equal(from.IP) || int(port) != from.Port {
		t.Fatalf("mapped = %v:%d", ip, port)
	}
	// 不是 Binding Request / 长度不符 → 不回应
	bad := append([]byte(nil), req...)
	bad[1] = 0x11
	if stunResponse(bad, from) != nil || stunResponse(req[:19], from) != nil {
		t.Fatal("must ignore non-binding requests")
	}
}

func TestBuildHandlerValidation(t *testing.T) {
	if _, err := buildHandler("d.example.com", "not-an-ip", "", "ns1.example.com", "", time.Minute, 10); err == nil {
		t.Fatal("bad ip4 accepted")
	}
	if _, err := buildHandler("d.example.com", "203.0.113.1", "", "", "", time.Minute, 10); err == nil {
		t.Fatal("missing ns accepted")
	}
	if !isLoopbackAddr("127.0.0.1:8053") || isLoopbackAddr("0.0.0.0:8053") || isLoopbackAddr(":8053") {
		t.Fatal("isLoopbackAddr")
	}
}
