package main

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
)

func cnamePacket(t *testing.T, name string, id uint16, ip netip.Addr) []byte {
	t.Helper()
	q, err := buildDNSQuery(name, id)
	if err != nil {
		t.Fatal(err)
	}
	question := q[12:]
	cname := append([]byte{0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 8}, []byte{5, 'a', 'l', 'i', 'a', 's', 0xc0, 0x10}...)
	a := append([]byte{5, 'a', 'l', 'i', 'a', 's', 0xc0, 0x10, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4}, ip.AsSlice()...)
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr, id)
	binary.BigEndian.PutUint16(hdr[2:], 0x8180)
	binary.BigEndian.PutUint16(hdr[4:], 1)
	binary.BigEndian.PutUint16(hdr[6:], 2)
	return append(append(append(hdr, question...), cname...), a...)
}

func TestDNSCodecCNAME(t *testing.T) {
	id := uint16(0x1234)
	packet := cnamePacket(t, "app.test", id, netip.MustParseAddr("10.42.1.5"))
	got, err := parseDNSResponse(packet, "app.test", id)
	if err != nil || len(got) != 1 || got[0].String() != "10.42.1.5" {
		t.Fatalf("%v %v", got, err)
	}
	for _, cut := range []int{0, 1, 11, len(packet) - 1} {
		if _, err := parseDNSResponse(packet[:cut], "app.test", id); err == nil {
			t.Fatalf("accepted cut %d", cut)
		}
	}
	if _, err := parseDNSResponse(packet, "other.test", id); err == nil {
		t.Fatal("accepted wrong question")
	}
}

func TestDNSCompressedCycle(t *testing.T) {
	packet := make([]byte, 18)
	binary.BigEndian.PutUint16(packet, 7)
	binary.BigEndian.PutUint16(packet[2:], 0x8180)
	binary.BigEndian.PutUint16(packet[4:], 1)
	packet = append(packet[:12], 0xc0, 0x0c, 0, 1, 0, 1)
	if _, err := parseDNSResponse(packet, "a.b", 7); err == nil {
		t.Fatal("accepted pointer cycle")
	}
}

func TestDNSPinsFirstWinsAndFull(t *testing.T) {
	pins := newDNSPins()
	const n = 32
	start := make(chan struct{})
	out := make(chan netip.Addr, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			a, _ := pins.pin("race.example", netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}))
			out <- a
		}(i)
	}
	close(start)
	wg.Wait()
	close(out)
	first := ""
	for a := range out {
		if first == "" {
			first = a.String()
		}
		if a.String() != first {
			t.Fatalf("rebind %s != %s", a, first)
		}
	}
	for i := 1; i < MAX_DNS_CACHE; i++ {
		name := string(rune(0x1000 + i))
		if _, err := pins.pin(name, netip.MustParseAddr("10.0.0.1")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pins.pin("overflow.example", netip.MustParseAddr("10.0.0.2")); err == nil {
		t.Fatal("cache evicted instead of failing closed")
	}
}
