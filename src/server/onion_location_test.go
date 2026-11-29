package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTopLevelHTMLNavigationRequiresDocumentFetch(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://mail.example.test/page?lang=en", nil)
	request.Header.Set("Accept", "text/html,application/xhtml+xml")
	request.Header.Set("Sec-Fetch-Mode", "navigate")
	request.Header.Set("Sec-Fetch-Dest", "document")
	if !topLevelHTMLNavigation(request) {
		t.Fatal("top-level HTML document was not recognized")
	}
	request.Header.Set("Sec-Fetch-Dest", "image")
	if topLevelHTMLNavigation(request) {
		t.Fatal("non-document request was recognized as a top-level navigation")
	}
	request.Header.Set("Sec-Fetch-Dest", "document")
	request.Method = http.MethodPost
	if topLevelHTMLNavigation(request) {
		t.Fatal("non-GET request was recognized as a top-level navigation")
	}
}

func TestOnionLocationOnlyAppearsOnSuccessfulHTMLResponses(t *testing.T) {
	for _, test := range []struct {
		name        string
		status      int
		contentType string
		want        string
	}{
		{name: "HTML document", status: http.StatusOK, contentType: "text/html; charset=utf-8", want: "http://" + strings.Repeat("a", 56) + ".onion/page?lang=en"},
		{name: "redirect", status: http.StatusFound, contentType: "text/html; charset=utf-8"},
		{name: "JSON", status: http.StatusOK, contentType: "application/json"},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			writer := &onionLocationWriter{ResponseWriter: recorder, onionURL: test.want}
			writer.Header().Set("Content-Type", test.contentType)
			writer.WriteHeader(test.status)
			if got := recorder.Header().Get("Onion-Location"); got != test.want {
				t.Fatalf("Onion-Location = %q, want %q", got, test.want)
			}
		})
	}
}

func TestBuildOnionURLPreservesEncodedPathAndQuery(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://mail.example.test/a%2Fb?x=1&y=two", nil)
	got := buildOnionURL(request, strings.Repeat("b", 56)+".onion")
	want := "http://" + strings.Repeat("b", 56) + ".onion/a%2Fb?x=1&y=two"
	if got != want {
		t.Fatalf("buildOnionURL() = %q, want %q", got, want)
	}
}
