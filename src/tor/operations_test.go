package tor

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/apimgr/mail/src/config"
	"github.com/apimgr/mail/src/paths"
)

func TestOnionAddressAndTorKeyDirectoryRoundTrip(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	address := onionAddress(public)
	if len(address) != 62 || !onionPattern.MatchString(address) {
		t.Fatalf("onionAddress() = %q", address)
	}
	directory := filepath.Join(t.TempDir(), "candidate")
	if err := writeTorKeyDirectory(directory, address, private, public); err != nil {
		t.Fatal(err)
	}
	gotAddress, gotPrivate, gotPublic, err := readKeyDirectory(directory)
	if err != nil {
		t.Fatal(err)
	}
	if gotAddress != address || string(gotPrivate) != string(private) || string(gotPublic) != string(public) {
		t.Fatalf("read key identity = %q, want %q", gotAddress, address)
	}
	if runtime.GOOS != "windows" {
		for _, name := range []string{"hostname", "hs_ed25519_secret_key", "hs_ed25519_public_key"} {
			info, err := os.Stat(filepath.Join(directory, name))
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Errorf("%s mode = %04o, want 0600", name, info.Mode().Perm())
			}
		}
	}
}

func TestTorMaintenanceOperationsRejectInvalidRequests(t *testing.T) {
	appPaths := &paths.Paths{Config: t.TempDir(), Data: t.TempDir(), Log: t.TempDir()}
	manager := New(config.DefaultTorConfig(), appPaths, nil)
	defer func() { _ = manager.Close() }()
	if _, err := manager.StartVanity("a1", 1); !errors.Is(err, ErrValidation) {
		t.Fatalf("invalid vanity prefix error = %v", err)
	}
	if _, err := manager.StartVanity("a", runtime.NumCPU()+1); !errors.Is(err, ErrValidation) {
		t.Fatalf("invalid worker count error = %v", err)
	}
	if _, err := manager.ApplyVanity(""); !errors.Is(err, ErrCandidateNotFound) {
		t.Fatalf("apply without candidates error = %v", err)
	}
	if _, err := manager.ImportKeys(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, ErrValidation) {
		t.Fatalf("invalid key directory error = %v", err)
	}
}
