package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"testing/iotest"
)

type capture struct {
	packets [][]byte
	err     error
}

func (c *capture) SendDatagram(p []byte) error {
	c.packets = append(c.packets, bytes.Clone(p))
	return c.err
}

func framed(p []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...)
}

func TestSendPreservesDatagramBoundaries(t *testing.T) {
	var input []byte
	var want [][]byte
	for i := range 256 {
		n := []int{20, 84, 1120, maxPacket}[i%4]
		p := bytes.Repeat([]byte{byte(i)}, n)
		input = append(input, framed(p)...)
		want = append(want, p)
	}
	for _, r := range []io.Reader{bytes.NewReader(input), iotest.OneByteReader(bytes.NewReader(input))} {
		var c capture
		if err := send(&c, r); err != io.EOF {
			t.Fatal(err)
		}
		if len(c.packets) != len(want) {
			t.Fatalf("got %d packets, want %d", len(c.packets), len(want))
		}
		for i, packet := range want {
			if !bytes.Equal(c.packets[i], packet) {
				t.Fatalf("packet %d changed", i)
			}
		}
	}
}

func TestSendStopsAtInvalidInputOrSenderError(t *testing.T) {
	for _, invalid := range [][]byte{{0}, {0, 20}, {0, 20, 1}, {0, 0}, {0, 19}, {4, 127}, {255, 255}} {
		var c capture
		if err := send(&c, bytes.NewReader(invalid)); err == nil || err == io.EOF || len(c.packets) != 0 {
			t.Fatalf("unexpected result for %x: %v, %d packets", invalid, err, len(c.packets))
		}
	}
	closed := errors.New("closed")
	c := capture{err: closed}
	pair := bytes.Repeat(framed(make([]byte, 20)), 2)
	if err := send(&c, bytes.NewReader(pair)); err != closed || len(c.packets) != 1 {
		t.Fatalf("sender error %v, %d attempts", err, len(c.packets))
	}
}

type counter int

func (c *counter) SendDatagram(p []byte) error {
	*c += counter(len(p))
	return nil
}

func TestPipeFramingDoesNotAllocatePerPacket(t *testing.T) {
	packet := framed(make([]byte, 1120))
	allocations := func(count int) float64 {
		input := bytes.Repeat(packet, count)
		return testing.AllocsPerRun(5, func() {
			var bytesSent counter
			if err := send(&bytesSent, bytes.NewReader(input)); err != io.EOF || int(bytesSent) != count*1120 {
				t.Fatalf("sent %d bytes, error %v", bytesSent, err)
			}
		})
	}
	if one, burst := allocations(1), allocations(1024); burst > one+4 {
		t.Fatalf("allocations for 1 vs 1024 packets: %g vs %g", one, burst)
	}
}

// Measure only the helper's framing code. QUIC packet processing and the
// transport's own copy are intentionally outside this microbenchmark.
func BenchmarkPipeFraming(b *testing.B) {
	const packets = 8192
	for _, size := range []int{84, 1120} {
		name := "small"
		if size == 1120 {
			name = "mtu"
		}
		b.Run(name, func(b *testing.B) {
			input := bytes.Repeat(framed(make([]byte, size)), packets)
			b.ReportAllocs()
			b.SetBytes(int64(size * packets))
			for b.Loop() {
				var sent counter
				if err := send(&sent, bytes.NewReader(input)); err != io.EOF || int(sent) != size*packets {
					b.Fatalf("sent %d bytes, error %v", sent, err)
				}
			}
		})
	}
}
