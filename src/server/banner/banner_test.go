package banner

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestLayoutForWidth(t *testing.T) {
	tests := []struct {
		width int
		want  layout
	}{
		{width: 80, want: layoutFull},
		{width: 60, want: layoutCompact},
		{width: 40, want: layoutMinimal},
		{width: 39, want: layoutMicro},
	}
	for _, test := range tests {
		if got := layoutForWidth(test.width); got != test.want {
			t.Errorf("layoutForWidth(%d) = %d, want %d", test.width, got, test.want)
		}
	}
}

func TestPrintServerStartupBannerIncludesResolvedValuesInPlainMode(t *testing.T) {
	t.Setenv("TERM", "dumb")
	output := captureBannerOutput(t, func() {
		PrintServerStartupBanner(ServerBannerInfo{
			AppName: "MAIL", Version: "1.2.3", AppMode: "production", StartupDatetime: "November 27, 2026 at 12:00:00 EST",
			URLs: []string{"https://mail.example.test/base"}, OnionAddress: "mailabcd.onion", I2PAddress: "mailabcd.b32.i2p",
			SMTPAddress: "smtp.example.test:587", Lang: "en",
		})
	})
	for _, want := range []string{"MAIL v1.2.3", "Running in mode: production", "https://mail.example.test/base"} {
		if !strings.Contains(string(output), want) {
			t.Errorf("startup banner %q missing %q", output, want)
		}
	}
	for _, absent := range []string{"Tor: ", "I2P: ", "SMTP: ", "Server started on:", "__  __", "🚀"} {
		if strings.Contains(string(output), absent) {
			t.Errorf("plain startup banner %q contains %q", output, absent)
		}
	}
}

func TestPrintCompactAndMicroBanners(t *testing.T) {
	info := ServerBannerInfo{AppName: "MAIL", Version: "1.2.3", AppMode: "development", URLs: []string{"https://mail.example.test:8443"}}
	compact := captureBannerOutput(t, func() { printCompact(info, "Mode", false, false) })
	if !strings.Contains(compact, "Mode: development") || !strings.Contains(compact, "https://mail.example.test") {
		t.Fatalf("compact banner = %q", compact)
	}
	micro := captureBannerOutput(t, func() { printAtWidth(info, 39) })
	if micro != "MAIL :8443\n" {
		t.Fatalf("micro banner = %q", micro)
	}
	minimal := captureBannerOutput(t, func() { printAtWidth(info, 40) })
	if !strings.Contains(minimal, "MAIL 1.2.3") || !strings.Contains(minimal, "mail.example.test:8443") {
		t.Fatalf("minimal banner = %q", minimal)
	}
	noURL := captureBannerOutput(t, func() { printAtWidth(ServerBannerInfo{AppName: "MAIL"}, 39) })
	if noURL != "MAIL\n" {
		t.Fatalf("micro banner without URL = %q", noURL)
	}
}

func TestPrintRichBannerDetailsAndDefaultPorts(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "")
	info := ServerBannerInfo{
		AppName: "MAIL", Version: "1.2.3", AppMode: "production", StartupDatetime: "Nov 27, 2026",
		URLs: []string{"https://mail.example.test"}, OnionAddress: "mailabcd.onion", I2PAddress: "mailabcd.b32.i2p",
		SMTPAddress: "smtp.example.test:587", SetupToken: "once",
	}
	output := captureBannerOutput(t, func() { printAtWidth(info, 80) })
	for _, want := range []string{"🚀 MAIL", "https://mail.example.test", "Tor: http://mailabcd.onion", "I2P: http://mailabcd.b32.i2p", "SMTP: smtp.example.test:587", "Nov 27, 2026", "Setup token: once"} {
		if !strings.Contains(output, want) {
			t.Errorf("rich banner %q missing %q", output, want)
		}
	}
	if got := shortHostPort("https://mail.example.test"); got != "mail.example.test:443" {
		t.Errorf("default HTTPS host/port = %q", got)
	}
	if got := shortHostPort("http://[2001:db8::1]:8080"); got != "[2001:db8::1]:8080" {
		t.Errorf("IPv6 host/port = %q", got)
	}
}

func TestTerminalColorAndStyled(t *testing.T) {
	for _, want := range []bool{false, true} {
		force := want
		if got := terminalColor(&force); got != want {
			t.Errorf("terminalColor(%t) = %t", want, got)
		}
	}
	if got := styled("MAIL", false); got != "MAIL" {
		t.Errorf("unstyled value = %q", got)
	}
	if got := styled("MAIL", true); !strings.Contains(got, "\x1b[") {
		t.Errorf("styled value = %q", got)
	}
}

func TestShortURLFallback(t *testing.T) {
	if got := shortURL("https://example.test/path"); got != "example.test" {
		t.Errorf("shortURL() = %q", got)
	}
	if got := shortURL("example.test/path"); got != "example.test/path" {
		t.Errorf("shortURL() fallback = %q", got)
	}
}

func captureBannerOutput(t *testing.T, fn func()) string {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	os.Stdout = writer
	fn()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = previous
	output, err := io.ReadAll(reader)
	if closeErr := reader.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(output)
}
