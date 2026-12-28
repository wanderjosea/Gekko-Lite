package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

func dnsWireName(name string) ([]byte, error) {
	if !validHostname(name) {
		return nil, errors.New("nombre DNS inválido")
	}
	out := make([]byte, 0, len(name)+2)
	for _, label := range strings.Split(name, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0), nil
}
func buildDNSQuery(name string, id uint16) ([]byte, error) {
	wire, err := dnsWireName(name)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 12, 12+len(wire)+4)
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], 0x0100)
	binary.BigEndian.PutUint16(out[4:6], 1)
	out = append(out, wire...)
	out = append(out, 0, 1, 0, 1)
	return out, nil
}
func dnsReadName(packet []byte, offset int, seen map[int]bool, depth int) (string, int, error) {
	if depth > DNS_MAX_RECORDS || offset >= len(packet) || seen[offset] {
		return "", 0, errors.New("nombre DNS comprimido inválido")
	}
	labels := []string{}
	end := offset
	for {
		if offset >= len(packet) {
			return "", 0, errors.New("nombre DNS truncado")
		}
		size := int(packet[offset])
		if size&0xc0 == 0xc0 {
			if offset+1 >= len(packet) {
				return "", 0, errors.New("puntero DNS truncado")
			}
			ptr := (size&0x3f)<<8 | int(packet[offset+1])
			next := make(map[int]bool, len(seen)+1)
			for k, v := range seen {
				next[k] = v
			}
			next[offset] = true
			suffix, _, err := dnsReadName(packet, ptr, next, depth+1)
			if err != nil {
				return "", 0, err
			}
			if suffix != "" {
				labels = append(labels, strings.Split(suffix, ".")...)
			}
			end = offset + 2
			break
		}
		if size&0xc0 != 0 || size > 63 {
			return "", 0, errors.New("etiqueta DNS inválida")
		}
		offset++
		if size == 0 {
			end = offset
			break
		}
		if offset+size > len(packet) {
			return "", 0, errors.New("etiqueta DNS truncada")
		}
		label := packet[offset : offset+size]
		for _, b := range label {
			if b > 0x7f {
				return "", 0, errors.New("etiqueta DNS no ASCII")
			}
		}
		labels = append(labels, strings.ToLower(string(label)))
		offset += size
		length := 0
		for _, l := range labels {
			length += len(l) + 1
		}
		if length > 254 {
			return "", 0, errors.New("nombre DNS demasiado largo")
		}
	}
	return strings.Join(labels, "."), end, nil
}
func parseDNSResponse(packet []byte, name string, id uint16) ([]netip.Addr, error) {
	if len(packet) < 12 || len(packet) > 65535 {
		return nil, errors.New("respuesta DNS truncada")
	}
	rid := binary.BigEndian.Uint16(packet[0:2])
	flags := binary.BigEndian.Uint16(packet[2:4])
	qd := binary.BigEndian.Uint16(packet[4:6])
	an := int(binary.BigEndian.Uint16(packet[6:8]))
	ns := int(binary.BigEndian.Uint16(packet[8:10]))
	ar := int(binary.BigEndian.Uint16(packet[10:12]))
	if rid != id || flags&0x8000 == 0 || flags&0x7800 != 0 || flags&0xf != 0 || qd != 1 || an+ns+ar > DNS_MAX_RECORDS {
		return nil, errors.New("respuesta DNS inválida")
	}
	q, off, err := dnsReadName(packet, 12, map[int]bool{}, 0)
	if err != nil || off+4 > len(packet) || q != name || binary.BigEndian.Uint16(packet[off:off+2]) != 1 || binary.BigEndian.Uint16(packet[off+2:off+4]) != 1 {
		return nil, errors.New("pregunta DNS distinta")
	}
	off += 4
	aliases := map[string]string{}
	addresses := map[string][]netip.Addr{}
	for i := 0; i < an; i++ {
		owner, n, err := dnsReadName(packet, off, map[int]bool{}, 0)
		if err != nil {
			return nil, err
		}
		off = n
		if off+10 > len(packet) {
			return nil, errors.New("registro DNS truncado")
		}
		typ := binary.BigEndian.Uint16(packet[off:])
		class := binary.BigEndian.Uint16(packet[off+2:])
		rdlen := int(binary.BigEndian.Uint16(packet[off+8:]))
		off += 10
		end := off + rdlen
		if end > len(packet) || class != 1 {
			return nil, errors.New("registro DNS inválido")
		}
		if typ == 1 && rdlen == 4 {
			addresses[owner] = append(addresses[owner], netip.AddrFrom4([4]byte(packet[off:end])))
		} else if typ == 5 {
			target, consumed, err := dnsReadName(packet, off, map[int]bool{}, 0)
			if err != nil || consumed != end {
				return nil, errors.New("CNAME DNS inválido")
			}
			aliases[owner] = target
		}
		off = end
	}
	current := name
	seen := map[string]bool{}
	for i := 0; i <= DNS_MAX_CNAME; i++ {
		if seen[current] {
			return nil, errors.New("ciclo CNAME")
		}
		seen[current] = true
		if a, ok := addresses[current]; ok {
			return a, nil
		}
		next, ok := aliases[current]
		if !ok {
			break
		}
		current = next
	}
	return nil, errors.New("DNS no devolvió A en la misma respuesta")
}
func QueryDNSA(name string, dns netip.Addr) ([]netip.Addr, error) {
	if !dns.Is4() {
		return nil, errors.New("resolvedor DNS inválido")
	}
	var idbuf [2]byte
	if _, err := rand.Read(idbuf[:]); err != nil {
		return nil, err
	}
	id := binary.BigEndian.Uint16(idbuf[:])
	query, err := buildDNSQuery(name, id)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), DNS_TIMEOUT)
	defer cancel()
	udpAddr := &net.UDPAddr{IP: net.IP(dns.AsSlice()), Port: 53}
	conn, err := net.DialUDP("udp4", nil, udpAddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(DNS_TIMEOUT))
	if _, err = conn.Write(query); err != nil {
		return nil, err
	}
	packet := make([]byte, 4096)
	n, err := conn.Read(packet)
	if err != nil {
		return nil, err
	}
	packet = packet[:n]
	if len(packet) < 4 {
		return nil, errors.New("respuesta DNS truncada")
	}
	if binary.BigEndian.Uint16(packet[2:4])&0x0200 != 0 {
		d := net.Dialer{}
		tcp, err := d.DialTCP(ctx, "tcp4", netip.AddrPort{}, netip.AddrPortFrom(dns, 53))
		if err != nil {
			return nil, err
		}
		defer tcp.Close()
		_ = tcp.SetDeadline(time.Now().Add(DNS_TIMEOUT))
		hdr := []byte{byte(len(query) >> 8), byte(len(query))}
		if _, err = tcp.Write(append(hdr, query...)); err != nil {
			return nil, err
		}
		var sz [2]byte
		if _, err = io.ReadFull(tcp, sz[:]); err != nil {
			return nil, err
		}
		size := int(binary.BigEndian.Uint16(sz[:]))
		packet = make([]byte, size)
		if _, err = io.ReadFull(tcp, packet); err != nil {
			return nil, err
		}
	}
	return parseDNSResponse(packet, name, id)
}

type dnsPins struct {
	mu     sync.Mutex
	values map[string]netip.Addr
}

func newDNSPins() *dnsPins { return &dnsPins{values: map[string]netip.Addr{}} }
func (p *dnsPins) get(name string) (netip.Addr, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v, ok := p.values[name]
	return v, ok
}
func (p *dnsPins) pin(name string, addr netip.Addr) (netip.Addr, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if v, ok := p.values[name]; ok {
		return v, nil
	}
	if len(p.values) >= MAX_DNS_CACHE {
		return netip.Addr{}, errors.New("cache DNS completa")
	}
	p.values[name] = addr
	return addr, nil
}
