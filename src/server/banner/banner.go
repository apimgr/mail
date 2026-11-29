package banner

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/apimgr/mail/src/common/i18n"
	"golang.org/x/term"
)

// ServerBannerInfo contains values resolved by the server startup flow.
type ServerBannerInfo struct {
	AppName         string
	Version         string
	AppMode         string
	StartupDatetime string
	URLs            []string
	OnionAddress    string
	I2PAddress      string
	SMTPAddress     string
	SetupToken      string
	ForceColor      *bool
	Lang            string
}

// PrintServerStartupBanner selects a startup layout using the current terminal width.
func PrintServerStartupBanner(info ServerBannerInfo) {
	width, _, _ := term.GetSize(int(os.Stdout.Fd()))
	if width <= 0 {
		width = 80
	}
	printAtWidth(info, width)
}

func printAtWidth(info ServerBannerInfo, width int) {
	catalog, _ := i18n.Load()
	modeLabel := translate(catalog, info.Lang, "cli.running_in_mode_label")
	color := terminalColor(info.ForceColor)
	emojis := os.Getenv("TERM") != "dumb" && os.Getenv("NO_COLOR") == "" && (info.ForceColor == nil || *info.ForceColor)
	if !emojis {
		printPlain(info, modeLabel)
		return
	}
	switch layoutForWidth(width) {
	case layoutFull:
		printFull(info, modeLabel, color, emojis)
	case layoutCompact:
		printCompact(info, modeLabel, color, emojis)
	case layoutMinimal:
		fmt.Printf("%s %s\n", info.AppName, info.Version)
		for _, raw := range info.URLs {
			fmt.Println(shortHostPort(raw))
		}
	default:
		if len(info.URLs) == 0 {
			fmt.Println(info.AppName)
			return
		}
		port := shortPort(info.URLs[0])
		if port == "" {
			fmt.Println(info.AppName)
			return
		}
		fmt.Printf("%s :%s\n", info.AppName, port)
	}
}

type layout uint8

const (
	layoutMicro layout = iota
	layoutMinimal
	layoutCompact
	layoutFull
)

func layoutForWidth(width int) layout {
	switch {
	case width >= 80:
		return layoutFull
	case width >= 60:
		return layoutCompact
	case width >= 40:
		return layoutMinimal
	default:
		return layoutMicro
	}
}

func printFull(info ServerBannerInfo, modeLabel string, color, emojis bool) {
	if emojis {
		fmt.Println(" __  __       _ _")
		fmt.Println("|  \\/  | __ _(_) |")
		fmt.Println("| |\\/| |/ _` | | |")
		fmt.Println("|_|  |_|\\__,_|_|_|")
		fmt.Println()
	}
	if emojis {
		fmt.Printf("🚀 %s v%s\n", styled(info.AppName, color), info.Version)
	} else {
		fmt.Printf("%s v%s\n", info.AppName, info.Version)
	}
	fmt.Printf("%s: %s\n", modeLabel, info.AppMode)
	for _, raw := range info.URLs {
		if emojis {
			fmt.Printf("  🌐 %s\n", raw)
		} else {
			fmt.Printf("  %s\n", raw)
		}
	}
	if emojis {
		printOverlayAndDetails(info, emojis)
		fmt.Println()
	}
}

func printPlain(info ServerBannerInfo, modeLabel string) {
	fmt.Printf("%s v%s\n", info.AppName, info.Version)
	fmt.Printf("%s: %s\n", modeLabel, info.AppMode)
	for _, raw := range info.URLs {
		fmt.Printf("  %s\n", raw)
	}
	fmt.Println()
}

func printCompact(info ServerBannerInfo, modeLabel string, color, emojis bool) {
	if emojis {
		fmt.Printf("🚀 %s v%s\n", styled(info.AppName, color), info.Version)
	} else {
		fmt.Printf("%s v%s\n", info.AppName, info.Version)
	}
	fmt.Printf("%s: %s\n", modeLabel, info.AppMode)
	for _, raw := range info.URLs {
		if emojis {
			fmt.Printf("🌐 %s\n", raw)
		} else {
			fmt.Println(raw)
		}
	}
	printOverlayAndDetails(info, emojis)
}

func printOverlayAndDetails(info ServerBannerInfo, emojis bool) {
	catalog, _ := i18n.Load()
	if info.OnionAddress != "" {
		prefix := translate(catalog, info.Lang, "server.banner.tor") + ": "
		if emojis {
			prefix = "🧅 " + prefix
		}
		fmt.Printf("%shttp://%s\n", prefix, info.OnionAddress)
	}
	if info.I2PAddress != "" {
		fmt.Printf("%s: http://%s\n", translate(catalog, info.Lang, "server.banner.i2p"), info.I2PAddress)
	}
	if info.SMTPAddress != "" {
		fmt.Printf("%s: %s\n", translate(catalog, info.Lang, "server.banner.smtp"), info.SMTPAddress)
	}
	if info.StartupDatetime != "" {
		fmt.Printf("%s: %s\n", translate(catalog, info.Lang, "server.banner.started_on"), info.StartupDatetime)
	}
	if info.SetupToken != "" {
		fmt.Printf("%s: %s\n", translate(catalog, info.Lang, "server.banner.setup_token"), info.SetupToken)
	}
}

func translate(catalog *i18n.Catalog, language, key string) string {
	if catalog == nil {
		return key
	}
	return catalog.Translate(language, key)
}

func terminalColor(force *bool) bool {
	if force != nil {
		return *force
	}
	return term.IsTerminal(int(os.Stdout.Fd())) && os.Getenv("TERM") != "dumb" && os.Getenv("NO_COLOR") == ""
}

func styled(value string, enabled bool) string {
	if !enabled {
		return value
	}
	return "\x1b[1;36m" + value + "\x1b[0m"
}

func shortURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err == nil && parsed.Host != "" {
		return parsed.Host
	}
	return strings.TrimPrefix(strings.TrimPrefix(raw, "https://"), "http://")
}

func shortHostPort(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" {
		return shortURL(raw)
	}
	port := parsed.Port()
	if port == "" {
		port = schemePort(parsed.Scheme)
	}
	if port == "" {
		return parsed.Host
	}
	return net.JoinHostPort(parsed.Hostname(), port)
}

func shortPort(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if port := parsed.Port(); port != "" {
		return port
	}
	return schemePort(parsed.Scheme)
}

func schemePort(scheme string) string {
	switch strings.ToLower(scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}
