package i2p

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestI2PBase64RoundTripUsesSAMAlphabet(t *testing.T) {
	data := make([]byte, 256)
	for i := range data {
		data[i] = byte(i)
	}
	encoded := i2pBase64.EncodeToString(data)
	if !strings.ContainsAny(encoded, "-~") {
		t.Fatal("test value does not exercise both I2P-specific base64 characters")
	}
	decoded, err := i2pBase64.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if string(decoded) != string(data) {
		t.Fatal("I2P base64 round trip changed bytes")
	}
}

func TestDestinationAddressUsesDestinationCertificateLength(t *testing.T) {
	bytes := make([]byte, 400)
	binary.BigEndian.PutUint16(bytes[385:387], 4)
	priv := i2pBase64.EncodeToString(bytes)
	address, err := destinationAddress(priv)
	if err != nil {
		t.Fatal(err)
	}
	const wantAddress = "2gqojishy4iphofa32eliw6kouz3g7myvxlshvq5vb6m3u24hxvq.b32.i2p"
	if address != wantAddress {
		t.Fatalf("destination address = %q, want %q", address, wantAddress)
	}
	destination, err := destinationBytes(priv)
	if err != nil {
		t.Fatal(err)
	}
	if len(destination) != 391 {
		t.Fatalf("destination length = %d, want 391", len(destination))
	}
}

func TestDestinationBytesRejectsInvalidBase64AndCertificateBounds(t *testing.T) {
	if _, err := destinationBytes("not+I2P/base64"); err == nil {
		t.Fatal("standard base64 alphabet was accepted")
	}
	if _, err := destinationBytes(i2pBase64.EncodeToString(make([]byte, 100))); err == nil {
		t.Fatal("short destination was accepted")
	}
	badCertificate := make([]byte, 387)
	binary.BigEndian.PutUint16(badCertificate[385:387], 1)
	if _, err := destinationBytes(i2pBase64.EncodeToString(badCertificate)); err == nil {
		t.Fatal("destination with an out-of-range certificate was accepted")
	}
}

func TestParsePrivateDestinationExtractsValidBareValue(t *testing.T) {
	key := make([]byte, 400)
	binary.BigEndian.PutUint16(key[385:387], 4)
	priv := i2pBase64.EncodeToString(key)
	got, err := parsePrivateDestination("DEST REPLY RESULT=OK PUB=public PRIV=" + priv)
	if err != nil {
		t.Fatal(err)
	}
	if got != priv {
		t.Fatalf("private destination = %q, want bare value %q", got, priv)
	}
	got, err = parsePrivateDestination("DEST REPLY PUB=public PRIV=" + priv)
	if err != nil || got != priv {
		t.Fatalf("documented DEST REPLY without RESULT = (%q, %v), want private destination", got, err)
	}
}

func TestParsePrivateDestinationDoesNotExposeKeyOnFailure(t *testing.T) {
	secret := "private-material"
	if _, err := parsePrivateDestination("DEST RESULT=INVALID_KEY PRIV=" + secret); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("unsafe parse error: %v", err)
	}
}

func TestParsePrivateDestinationRejectsExplicitSAMFailure(t *testing.T) {
	key := make([]byte, 400)
	binary.BigEndian.PutUint16(key[385:387], 4)
	priv := i2pBase64.EncodeToString(key)
	if _, err := parsePrivateDestination("DEST REPLY RESULT=I2P_ERROR PRIV=" + priv); err == nil {
		t.Fatal("explicit SAM failure was accepted")
	}
}

func TestEmptyDirectoryRemovesExistingTunnelDefinitions(t *testing.T) {
	root := t.TempDir()
	tunnels := filepath.Join(root, "tunnels.d")
	if err := os.MkdirAll(filepath.Join(tunnels, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tunnels, "site.conf"), []byte("[http]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tunnels, "nested", "other.conf"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := emptyDirectory(tunnels); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(tunnels)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("tunnels.d still contains %d entries", len(entries))
	}
}

func TestSAMHelloAndExchange(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()
	go func() {
		buf := make([]byte, 128)
		_, _ = server.Read(buf)
		_, _ = server.Write([]byte("HELLO REPLY RESULT=OK VERSION=3.3\n"))
	}()
	if err := samHello(client, time.Second); err != nil {
		t.Fatal(err)
	}
}
