//go:build with_quic

package route

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/httpdebug"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/crypto/hkdf"
)

// Construct encrypted wire Initials, including the unsupported Draft29 wire
// version. Testing an h3-29 ALPN string alone does not exercise that decision.
func captureWireInitial(t *testing.T, version uint32, sni, alpn string) []byte {
	t.Helper()
	client := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: sni, NextProtos: []string{alpn}, InsecureSkipVerify: true}})
	defer client.Close()
	client.SetTransportParameters(nil)
	if err := client.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	var hello []byte
	for {
		event := client.NextEvent()
		if event.Kind == tls.QUICNoEvent {
			break
		}
		if event.Kind == tls.QUICErrorEvent {
			t.Fatal(event.Err)
		}
		if event.Kind == tls.QUICWriteData && event.Level == tls.QUICEncryptionLevelInitial {
			hello = append(hello, event.Data...)
		}
	}
	if len(hello) == 0 {
		t.Fatal("no QUIC ClientHello")
	}
	varint := func(dst []byte, value int) []byte {
		if value >= 1<<14 {
			t.Fatal("oversized test Initial")
		}
		return append(dst, byte(value>>8)|0x40, byte(value))
	}
	plain := varint([]byte{6, 0}, len(hello)) // CRYPTO, offset zero, length
	plain = append(plain, hello...)
	for len(plain) < 1200 {
		plain = append(plain, 0)
	}
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	header := []byte{0xc3, 0, 0, 0, 0, byte(len(dcid))}
	binary.BigEndian.PutUint32(header[1:5], version)
	header = append(header, dcid...)
	header = append(header, 0, 0) // empty source CID and token
	header = varint(header, 4+len(plain)+16)
	pnOffset := len(header)
	header = append(header, 0, 0, 0, 0)
	salt := []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	if version == 0xff00001d {
		salt = []byte{0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99}
	}
	expand := func(secret []byte, label string, length int) []byte {
		label = "tls13 " + label
		info := append([]byte{byte(length >> 8), byte(length), byte(len(label))}, []byte(label)...)
		info = append(info, 0)
		value := make([]byte, length)
		if _, err := io.ReadFull(hkdf.Expand(sha256.New, secret, info), value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	secret := expand(hkdf.Extract(sha256.New, dcid, salt), "client in", 32)
	key, err := aes.NewCipher(expand(secret, "quic key", 16))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	packet := append(header, aead.Seal(nil, expand(secret, "quic iv", 12), plain, header)...)
	hp, err := aes.NewCipher(expand(secret, "quic hp", 16))
	if err != nil {
		t.Fatal(err)
	}
	mask := make([]byte, aes.BlockSize)
	hp.Encrypt(mask, packet[pnOffset+4:pnOffset+4+aes.BlockSize])
	packet[0] ^= mask[0] & 0x0f
	for index := 0; index < 4; index++ {
		packet[pnOffset+index] ^= mask[index+1]
	}
	return packet
}

func testBboxHTTPDebugQUICWireVersionAndNoSNIFallback(t *testing.T, directory string) {
	_, _, pem, signer, _ := captureQUICCertificates(t)
	prepared, err := httpdebug.PrepareProcessing(directory, &httpdebug.MITMConfig{Enabled: true, H3: true, BlockQUIC: true,
		Hosts: []string{"origin.test", "198.51.100.9"}, Ports: []uint16{443}, Packages: []string{"com.test"}}, nil, nil, pem, signer, "UTC")
	if err != nil {
		t.Fatal(err)
	}
	httpdebug.ActivateProcessing(prepared, nil, nil)
	t.Cleanup(httpdebug.StopService)
	for _, test := range []struct {
		name, sni, alpn    string
		version            uint32
		selected, rejected bool
	}{
		{"Draft29-matched", "origin.test", "h3-29", 0xff00001d, false, true},
		{"Draft29-outside-scope", "outside.test", "h3-29", 0xff00001d, false, false},
		{"v1-without-SNI-unsupported-H3", "", "h3-29", 1, false, true},
		{"v1-without-SNI-supported-H3", "", "h3", 1, true, false},
		{"v1-without-SNI-non-HTTP", "", "raw-quic", 1, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			packet := captureWireInitial(t, test.version, test.sni, test.alpn)
			original := append([]byte(nil), packet...)
			metadata := adapter.InboundContext{Network: "udp", Domain: "wrong-dns-mapping.test", Source: M.ParseSocksaddr("192.0.2.2:1234"), Destination: M.ParseSocksaddr("198.51.100.9:443"), ProcessInfo: &adapter.ConnectionOwner{PackageNames: []string{"com.test"}}}
			local, peer := newDebugPacketPipe(metadata.Source, metadata.Destination)
			defer local.Close()
			defer peer.Close()
			buffer := N.NewPacketBuffer()
			*buffer = N.PacketBuffer{Buffer: buf.As(packet), Destination: metadata.Destination}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			buffers, selected, rejected := debugObserveQUIC(ctx, local, metadata, []*N.PacketBuffer{buffer})
			defer N.ReleaseMultiPacketBuffer(buffers)
			if (selected != nil) != test.selected || rejected != test.rejected {
				t.Fatalf("selected=%v rejected=%v", selected, rejected)
			}
			if len(buffers) != 1 || buffers[0].Destination != metadata.Destination || !bytes.Equal(buffers[0].Buffer.Bytes(), original) {
				t.Fatal("Initial inspection changed the replayed datagram or destination")
			}
			if selected != nil && test.sni == "" && selected.metadata.Host != "198.51.100.9" {
				t.Fatalf("DNS name substituted for absent SNI: %+v", selected.metadata)
			}
		})
	}
}
