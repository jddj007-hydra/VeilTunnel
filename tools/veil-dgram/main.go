// veil-dgram handles one authenticated VeilNet connection. Its inherited pipes
// carry the ticket and IP packets. Never put credentials in process arguments.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"time"

	"github.com/quic-go/quic-go"
)

const maxPacket = 1150

func main() {
	if err := run(); err != nil && !errors.Is(err, io.EOF) {
		fmt.Fprintln(os.Stderr, "veil-dgram:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 3 || (os.Args[1] != "listen" && os.Args[1] != "dial") {
		return errors.New("expected listen/dial and address")
	}
	server := os.Args[1] == "listen"
	var ticket [32]byte
	if _, err := io.ReadFull(os.Stdin, ticket[:]); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cfg := &quic.Config{EnableDatagrams: true, MaxIncomingStreams: 1, MaxIncomingUniStreams: -1,
		MaxIdleTimeout: 10 * time.Second, KeepAlivePeriod: 3 * time.Second, InitialPacketSize: 1200,
		DisablePathMTUDiscovery: true}
	conf := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"veil-ip-1"}}
	var c *quic.Conn
	var err error
	if server {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return e
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if e != nil {
			return e
		}
		conf.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
		listener, e := quic.ListenAddr(os.Args[2], conf, cfg)
		if e != nil {
			return e
		}
		defer listener.Close()
		pin := sha256.Sum256(der)
		head := binary.BigEndian.AppendUint16(nil, uint16(listener.Addr().(*net.UDPAddr).Port))
		if _, e = os.Stdout.Write(append(head, pin[:]...)); e != nil {
			return e
		}
		c, err = listener.Accept(ctx)
	} else {
		var pin [32]byte
		if _, err = io.ReadFull(os.Stdin, pin[:]); err != nil {
			return err
		}
		// The exact ephemeral certificate hash was delivered in the sealed Open reply.
		conf.InsecureSkipVerify = true
		conf.VerifyConnection = func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 1 && sha256.Sum256(s.PeerCertificates[0].Raw) == pin {
				return nil
			}
			return errors.New("VeilNet certificate mismatch")
		}
		c, err = quic.DialAddr(ctx, os.Args[2], conf, cfg)
	}
	if err != nil {
		return err
	}
	defer c.CloseWithError(0, "")
	if !c.ConnectionState().SupportsDatagrams.Remote {
		return errors.New("peer did not negotiate DATAGRAM")
	}
	if err = authenticate(ctx, c, server, ticket); err != nil {
		return err
	}
	cancel()
	if _, err = os.Stdout.Write([]byte{1}); err != nil {
		return err
	}
	done := make(chan error, 2)
	go func() { done <- send(c, os.Stdin) }()
	go func() { done <- receive(c, os.Stdout) }()
	return <-done
}

func authenticate(ctx context.Context, c *quic.Conn, server bool, ticket [32]byte) error {
	var s *quic.Stream
	var err error
	if server {
		s, err = c.AcceptStream(ctx)
	} else {
		s, err = c.OpenStreamSync(ctx)
	}
	if err != nil {
		return err
	}
	defer s.Close()
	deadline, _ := ctx.Deadline()
	if err = s.SetDeadline(deadline); err != nil {
		return err
	}
	if server {
		var proof [32]byte
		if _, err = io.ReadFull(s, proof[:]); err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(ticket[:], proof[:]) != 1 {
			return errors.New("invalid session ticket")
		}
		_, err = s.Write([]byte{1})
		return err
	}
	if _, err = s.Write(ticket[:]); err != nil {
		return err
	}
	var ack [1]byte
	if _, err = io.ReadFull(s, ack[:]); err != nil {
		return err
	}
	if ack[0] != 1 {
		return errors.New("missing confirmation")
	}
	return nil
}

type datagramSender interface {
	SendDatagram([]byte) error
}

func send(c datagramSender, r io.Reader) error {
	// A pipe read can contain several complete messages. Don't wait for a
	// batch to fill. quic-go copies p before returning from SendDatagram.
	input := bufio.NewReaderSize(r, 4096)
	for {
		header, err := input.Peek(2)
		if err != nil {
			if err == io.EOF && len(header) != 0 {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		n := int(binary.BigEndian.Uint16(header))
		if n < 20 || n > maxPacket {
			return errors.New("invalid IP packet size")
		}
		frame, err := input.Peek(n + 2)
		if err != nil {
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		if err := c.SendDatagram(frame[2:]); err != nil {
			return err
		}
		input.Discard(n + 2) // the complete frame is buffered
	}
}

func receive(c *quic.Conn, w io.Writer) error {
	var frame [2 + maxPacket]byte
	for {
		b, err := c.ReceiveDatagram(context.Background())
		if err != nil {
			return err
		}
		if len(b) < 20 || len(b) > maxPacket {
			continue
		}
		binary.BigEndian.PutUint16(frame[:], uint16(len(b)))
		copy(frame[2:], b)
		if _, err = w.Write(frame[:2+len(b)]); err != nil {
			return err
		}
	}
}
