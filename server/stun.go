package main

import (
	"encoding/binary"
	"log"
	"net"
)

const stunMagic = 0x2112A442

// stunResponse 对 Binding Request 返回 Binding Success，带上请求方的公网地址。
// 只回应合法的 Binding Request；响应只比请求多 12~24 字节，不会被拿来做放大攻击。
func stunResponse(req []byte, from *net.UDPAddr) []byte {
	if len(req) < 20 || binary.BigEndian.Uint16(req[0:2]) != 0x0001 {
		return nil
	}
	if int(binary.BigEndian.Uint16(req[2:4]))+20 != len(req) {
		return nil
	}
	rfc5389 := binary.BigEndian.Uint32(req[4:8]) == stunMagic
	ip4 := from.IP.To4()

	var attr []byte
	family, ipb := byte(0x02), from.IP.To16()
	if ip4 != nil {
		family, ipb = 0x01, ip4
	}
	if rfc5389 {
		// XOR-MAPPED-ADDRESS：端口和地址与 magic cookie（IPv6 还要加上事务 ID）异或
		x := make([]byte, 4+len(ipb))
		x[1] = family
		binary.BigEndian.PutUint16(x[2:4], uint16(from.Port)^(stunMagic>>16))
		key := req[4:20] // magic cookie + 事务 ID
		for i := range ipb {
			x[4+i] = ipb[i] ^ key[i]
		}
		attr = appendAttr(attr, 0x0020, x)
	} else {
		// RFC 3489 的老客户端：只认 MAPPED-ADDRESS（IPv4）
		if ip4 == nil {
			return nil
		}
		x := make([]byte, 8)
		x[1] = 0x01
		binary.BigEndian.PutUint16(x[2:4], uint16(from.Port))
		copy(x[4:], ip4)
		attr = appendAttr(attr, 0x0001, x)
	}

	resp := make([]byte, 20, 20+len(attr))
	binary.BigEndian.PutUint16(resp[0:2], 0x0101)
	binary.BigEndian.PutUint16(resp[2:4], uint16(len(attr)))
	copy(resp[4:20], req[4:20])
	return append(resp, attr...)
}

func appendAttr(b []byte, typ uint16, v []byte) []byte {
	var h [4]byte
	binary.BigEndian.PutUint16(h[0:2], typ)
	binary.BigEndian.PutUint16(h[2:4], uint16(len(v)))
	b = append(b, h[:]...)
	b = append(b, v...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func serveSTUN(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	log.Printf("STUN 监听 udp %s", addr)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				log.Printf("STUN 读取失败：%v", err)
				return
			}
			if resp := stunResponse(buf[:n], from.(*net.UDPAddr)); resp != nil {
				_, _ = pc.WriteTo(resp, from)
			}
		}
	}()
	return nil
}
