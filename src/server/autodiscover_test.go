package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/apimgr/mail/src/config"
)

func TestAutodiscoverRoutesReturnSameEnvelope(t *testing.T) {
	config := &config.Config{}
	config.Server.Update.CLIMinVersion = "1.2.3"
	server := New(config, nil)
	var responses []autodiscoverData
	for _, path := range []string{"/api/autodiscover", "/api/v1"} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "http://mail.example.test"+path, nil)
		server.Handler().ServeHTTP(recorder, request)
		if recorder.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, body = %s", path, recorder.Code, recorder.Body.String())
		}
		var response struct {
			OK   bool             `json:"ok"`
			Data autodiscoverData `json:"data"`
		}
		if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		if !response.OK {
			t.Fatalf("GET %s returned a failure envelope", path)
		}
		responses = append(responses, response.Data)
	}
	if !reflect.DeepEqual(responses[0], responses[1]) {
		t.Fatalf("discovery routes differ: %#v vs %#v", responses[0], responses[1])
	}
	data := responses[0]
	if data.Name != "mail" || data.API.CurrentVersion != "v1" || data.CLIMinVersion != "1.2.3" {
		t.Fatalf("autodiscover metadata = %#v", data)
	}
	if len(data.URLs) != 1 || data.URLs[0] != "http://mail.example.test" {
		t.Fatalf("autodiscover URLs = %#v", data.URLs)
	}
	if data.CLIVersions == nil || len(data.CLIVersions) != 0 {
		t.Fatalf("empty CLI catalog = %#v", data.CLIVersions)
	}
}

func TestAutodiscoverUsesConfiguredOriginsWithoutDuplicates(t *testing.T) {
	t.Setenv("DOMAIN", "mail.example.test, web.example.test https://secure.example.test")
	server := New(&config.Config{}, nil)
	request := httptest.NewRequest(http.MethodGet, "http://mail.example.test/api/autodiscover", nil)
	origins := server.discoverPublicOrigins(request)
	want := []string{"http://mail.example.test", "http://web.example.test", "https://secure.example.test"}
	if !reflect.DeepEqual(origins, want) {
		t.Fatalf("discoverPublicOrigins() = %#v, want %#v", origins, want)
	}
}

func TestAutodiscoverRootSlashRedirectsToCanonicalPath(t *testing.T) {
	server := New(&config.Config{}, nil)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "http://mail.example.test/api/v1/", nil)
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusMovedPermanently || recorder.Header().Get("Location") != "/api/v1" {
		t.Fatalf("root slash response = %d %q", recorder.Code, recorder.Header().Get("Location"))
	}
}

func TestCLICatalogPublishesOnlyChecksumVerifiedBinaries(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "cli")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	binary := "mail-cli-linux-amd64"
	content := []byte("binary payload")
	if err := os.WriteFile(filepath.Join(directory, binary), content, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(content)
	if err := os.WriteFile(filepath.Join(directory, "version.txt"), []byte("1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Sprintf("%s  %s\n", hex.EncodeToString(digest[:]), binary)
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	server := New(&config.Config{}, nil)
	server.appPaths.Data = root
	versions := server.cliVersions()
	if versions["linux-amd64"]["version"] != "1.2.3" || versions["linux-amd64"]["sha256"] != hex.EncodeToString(digest[:]) {
		t.Fatalf("verified CLI version = %#v", versions)
	}
	versions["linux-amd64"]["version"] = "caller mutation"
	if cached := server.cliVersions(); cached["linux-amd64"]["version"] != "1.2.3" {
		t.Fatalf("cached CLI catalog was mutable through the returned map: %#v", cached)
	}
	if err := os.WriteFile(filepath.Join(directory, binary), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if versions := server.cliVersions(); len(versions) != 0 {
		t.Fatalf("tampered CLI binary was published: %#v", versions)
	}
}

func TestCLIBinaryDownloadServesOnlyPublishedChecksummedFiles(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "artifacts")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	name := "mail-cli-linux-amd64"
	content := []byte("verified CLI")
	if err := os.WriteFile(filepath.Join(directory, name), content, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(content)
	if err := os.WriteFile(filepath.Join(directory, "version.txt"), []byte("2.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(digest[:]), name)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.CLI.BinaryDownload.Dir = directory
	server := New(cfg, nil)
	for _, test := range []struct {
		path string
		want int
	}{
		{path: "/cli/binaries/" + name, want: http.StatusOK},
		{path: "/cli/binaries/mail-cli-linux-arm64", want: http.StatusNotFound},
		{path: "/cli/binaries/../version.txt", want: http.StatusBadRequest},
	} {
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, test.path, nil))
		if recorder.Code != test.want {
			t.Errorf("GET %s status = %d, want %d; body=%s", test.path, recorder.Code, test.want, recorder.Body.String())
		}
		if test.want == http.StatusOK && recorder.Body.String() != string(content) {
			t.Errorf("download body = %q, want %q", recorder.Body.String(), content)
		}
	}
	cfg.CLI.BinaryDownload.RequireAuth = true
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/cli/binaries/"+name, nil))
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("auth-required download status = %d, want %d", recorder.Code, http.StatusUnauthorized)
	}
}
