package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/mail/src/config"
	"github.com/apimgr/mail/src/paths"
	torservice "github.com/apimgr/mail/src/tor"
	"github.com/mattn/go-isatty"
)

type torControlEnvelope struct {
	OK      bool            `json:"ok"`
	Data    json.RawMessage `json:"data"`
	Error   string          `json:"error"`
	Message string          `json:"message"`
}

func handleTorMaintenance(args []string) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		printTorMaintenanceHelp()
		return 0
	}
	command := args[0]
	args = args[1:]
	if command == "vanity" {
		if len(args) == 0 {
			printTorMaintenanceHelp()
			return 2
		}
		command = "vanity/" + args[0]
		args = args[1:]
	}
	var body map[string]any
	endpoint := "/server/tor/" + command
	method := http.MethodPost
	switch command {
	case "status":
		method = http.MethodGet
	case "validate", "restart", "regenerate", "vanity/start", "vanity/stop", "vanity/apply", "import-keys":
	default:
		fmt.Fprintf(os.Stderr, "%s: unknown Tor maintenance action %q\n", binaryName, command)
		return 2
	}
	if code := parseTorMaintenanceArgs(command, args, &body); code != 0 {
		return code
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	response, err := queryTorControl(ctx, method, endpoint, body)
	if err != nil {
		if command == "status" {
			printTorDiskStatus()
			return 0
		}
		if command == "validate" {
			return printTorDiskValidation()
		}
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		var envelope torControlEnvelope
		_ = json.Unmarshal(response.Body, &envelope)
		message := envelope.Message
		if message == "" {
			message = envelope.Error
		}
		if message == "" {
			message = http.StatusText(response.StatusCode)
		}
		fmt.Fprintf(os.Stderr, "%s: %s\n", binaryName, message)
		if response.StatusCode == http.StatusConflict {
			var details map[string]any
			_ = json.Unmarshal(response.Body, &details)
			if detail, ok := details["details"].(map[string]any); ok {
				if prefix, ok := detail["prefix"].(string); ok && prefix != "" {
					fmt.Fprintf(os.Stderr, "Running search prefix: %s\n", prefix)
				}
			}
		}
		return 1
	}
	var envelope torControlEnvelope
	if err := json.Unmarshal(response.Body, &envelope); err != nil || !envelope.OK {
		fmt.Fprintf(os.Stderr, "%s: invalid Tor control response\n", binaryName)
		return 1
	}
	printTorControlResult(command, envelope.Data)
	return 0
}

type torHTTPResponse struct {
	StatusCode int
	Body       []byte
}

func queryTorControl(ctx context.Context, method, endpoint string, body map[string]any) (torHTTPResponse, error) {
	port, err := statusPort()
	if err != nil {
		return torHTTPResponse{}, err
	}
	address := statusAddress()
	if ip, parseErr := netip.ParseAddr(address); parseErr != nil || !ip.IsLoopback() {
		address = "127.0.0.1"
	}
	basePath := strings.TrimRight(cliOptions.baseURL, "/")
	serverURL := "http://" + net.JoinHostPort(address, strconv.Itoa(port)) + basePath
	if _, err := queryStatusHealth(ctx, serverURL+"/server/healthz"); err != nil {
		return torHTTPResponse{}, errors.New("no running server detected; start the server first")
	}
	url := serverURL + endpoint
	var requestBody []byte
	if body != nil {
		requestBody, err = json.Marshal(body)
		if err != nil {
			return torHTTPResponse{}, err
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(requestBody))
	if err != nil {
		return torHTTPResponse{}, err
	}
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 3 * time.Minute}
	response, err := client.Do(request)
	if err != nil {
		return torHTTPResponse{}, errors.New("no running server detected; start the server first")
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	return torHTTPResponse{StatusCode: response.StatusCode, Body: data}, err
}

func parseTorMaintenanceArgs(command string, args []string, body *map[string]any) int {
	flags := flag.NewFlagSet("maintenance tor "+command, flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	confirm := flags.Bool("yes", false, "Confirm destructive changes without prompting")
	prefix := flags.String("prefix", "", "Vanity onion prefix")
	workers := flags.Int("workers", 0, "Vanity search workers")
	address := flags.String("address", "", "Vanity candidate address or prefix")
	path := flags.String("path", "", "Absolute path to an existing Tor key directory")
	positionals := make([]string, 0, len(args))
	for _, argument := range args {
		if argument == "--yes" {
			continue
		}
		positionals = append(positionals, argument)
	}
	if len(positionals) != len(args) {
		args = append([]string{"--yes"}, positionals...)
	}
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() > 0 {
		if command == "import-keys" && *path == "" && flags.NArg() == 1 {
			*path = flags.Arg(0)
		} else {
			fmt.Fprintf(os.Stderr, "%s: unexpected argument %q\n", binaryName, flags.Arg(0))
			return 2
		}
	}
	result := map[string]any(nil)
	switch command {
	case "regenerate":
		if !confirmTorAction(*confirm, "Regenerating the onion address will permanently disable the current address. Continue? [y/N] ") {
			return 1
		}
		result = map[string]any{"confirm": true}
	case "vanity/start":
		if *prefix == "" {
			fmt.Fprintln(os.Stderr, "tor vanity start requires --prefix")
			return 2
		}
		result = map[string]any{"prefix": *prefix}
		if *workers != 0 {
			result["workers"] = *workers
		}
	case "vanity/apply":
		if !confirmTorAction(*confirm, "Applying a candidate permanently disables the current onion address. Continue? [y/N] ") {
			return 1
		}
		result = map[string]any{"confirm": true}
		if *address != "" {
			result["address"] = *address
		}
	case "import-keys":
		if *path == "" || !filepath.IsAbs(*path) {
			fmt.Fprintln(os.Stderr, "tor import-keys requires an absolute key directory path")
			return 2
		}
		if !confirmTorAction(*confirm, "Importing keys permanently replaces the current onion address. Continue? [y/N] ") {
			return 1
		}
		result = map[string]any{"confirm": true, "path": filepath.Clean(*path)}
	}
	*body = result
	return 0
}

func confirmTorAction(yes bool, prompt string) bool {
	if yes {
		return true
	}
	if !stdoutIsTerminal() || !isatty.IsTerminal(os.Stdin.Fd()) {
		fmt.Fprintln(os.Stderr, "destructive Tor action requires --yes when not running interactively")
		return false
	}
	fmt.Fprint(os.Stderr, prompt)
	answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return err == nil && (strings.EqualFold(strings.TrimSpace(answer), "y") || strings.EqualFold(strings.TrimSpace(answer), "yes"))
}

func printTorControlResult(command string, data json.RawMessage) {
	var value map[string]any
	if err := json.Unmarshal(data, &value); err != nil {
		fmt.Println(string(data))
		return
	}
	pretty, _ := json.MarshalIndent(value, "", "  ")
	fmt.Println(string(pretty))
	_ = command
}

func printTorMaintenanceHelp() {
	fmt.Printf("%s Tor maintenance commands:\n\n", binaryName)
	fmt.Println("  status                         Show Tor status")
	fmt.Println("  validate                       Validate Tor configuration")
	fmt.Println("  restart                        Restart the managed Tor process")
	fmt.Println("  regenerate [--yes]             Regenerate the onion address")
	fmt.Println("  vanity start --prefix PREFIX   Search for a vanity address")
	fmt.Println("  vanity stop                    Stop a vanity search")
	fmt.Println("  vanity apply [--address VALUE] [--yes]")
	fmt.Println("  import-keys ABSOLUTE_PATH [--yes]")
}

func printTorDiskStatus() {
	path := statusDataDir()
	address := readStatusOverlayAddress(filepath.Join(path, "tor", "site", "hostname"), ".onion")
	fmt.Printf("Tor Hidden Service: %s\n", map[bool]string{true: "Connected", false: "unavailable"}[address != ""])
	if address != "" {
		fmt.Printf("Address: %s\n", address)
	}
}

func printTorDiskValidation() int {
	appPaths := paths.GetDefaultPaths()
	if cliOptions.configDir != "" {
		appPaths.Config = filepath.Clean(cliOptions.configDir)
	}
	if cliOptions.dataDir != "" {
		appPaths.Data = filepath.Clean(cliOptions.dataDir)
	}
	cfg, err := config.Load(filepath.Join(appPaths.Config, "server.yml"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "%s: load server configuration: %v\n", binaryName, err)
		return 1
	}
	manager := torservice.New(cfg.Server.Tor, appPaths, nil)
	defer func() { _ = manager.Close() }()
	validationErrors := manager.Validate()
	if len(validationErrors) == 0 {
		fmt.Println("Tor configuration is valid")
		return 0
	}
	for _, validationError := range validationErrors {
		fmt.Printf("%s: %s\n", validationError.Field, validationError.Message)
	}
	return 1
}
