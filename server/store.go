package main

import (
	"sync"
	"time"
)

// Store 按 token 记录"是哪些递归解析器来问的"，每条记录在最后一次被问到之后保留 ttl。
type Store struct {
	mu        sync.Mutex
	ttl       time.Duration
	maxTokens int
	maxPerTok int
	now       func() time.Time
	m         map[string]*entry
}

type entry struct {
	resolvers []string // 按首次出现的顺序去重
	subnets   []string // EDNS Client Subnet（Google 等公共 DNS 会带上用户所在网段）
	expires   time.Time
}

// Result 是 /api/dns/result/{token} 的返回体。dns_servers 是客户端解析的字段。
type Result struct {
	DNSServers    []string `json:"dns_servers"`
	ClientSubnets []string `json:"client_subnets"`
}

func NewStore(ttl time.Duration, maxTokens int) *Store {
	return &Store{ttl: ttl, maxTokens: maxTokens, maxPerTok: 32, now: time.Now, m: map[string]*entry{}}
}

// Record 记下一次查询。表满时丢弃新 token（旧 token 很快过期），不影响正在进行的检测。
func (s *Store) Record(token, resolver, subnet string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	e := s.m[token]
	if e == nil || now.After(e.expires) {
		if e == nil && len(s.m) >= s.maxTokens {
			s.sweepLocked(now)
			if len(s.m) >= s.maxTokens {
				return
			}
		}
		e = &entry{}
		s.m[token] = e
	}
	e.expires = now.Add(s.ttl)
	e.resolvers = addUnique(e.resolvers, resolver, s.maxPerTok)
	if subnet != "" {
		e.subnets = addUnique(e.subnets, subnet, s.maxPerTok)
	}
}

func (s *Store) Get(token string) Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := Result{DNSServers: []string{}, ClientSubnets: []string{}}
	if e := s.m[token]; e != nil && !s.now().After(e.expires) {
		r.DNSServers = append(r.DNSServers, e.resolvers...)
		r.ClientSubnets = append(r.ClientSubnets, e.subnets...)
	}
	return r
}

func (s *Store) Sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(s.now())
}

func (s *Store) sweepLocked(now time.Time) {
	for k, e := range s.m {
		if now.After(e.expires) {
			delete(s.m, k)
		}
	}
}

func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

func addUnique(list []string, v string, max int) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	if len(list) >= max {
		return list
	}
	return append(list, v)
}

// TXTStore 保存 ACME DNS-01 验证用的 TXT 记录（由 certbot 钩子经本机管理接口写入）。
// 同一个名字可以有多个值：泛域名和主域名的验证记录同名同时存在。
type TXTStore struct {
	mu sync.Mutex
	m  map[string][]string
}

func NewTXTStore() *TXTStore { return &TXTStore{m: map[string][]string{}} }

func (t *TXTStore) Add(name, value string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.m[name] = addUnique(t.m[name], value, 16)
}

func (t *TXTStore) Remove(name, value string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.m[name][:0]
	for _, v := range t.m[name] {
		if v != value && value != "" {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		delete(t.m, name)
	} else {
		t.m[name] = out
	}
}

func (t *TXTStore) Get(name string) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.m[name]...)
}
