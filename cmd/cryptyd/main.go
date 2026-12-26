package main

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"cryptyd/internal/api"
	"cryptyd/internal/config"
	"cryptyd/internal/engine"
	"cryptyd/internal/logging"
	"cryptyd/internal/mcp"
	"cryptyd/internal/store"
	"cryptyd/internal/version"
	"cryptyd/internal/winsvc"
)

//go:embed all:web
var webFS embed.FS

func main() {
	if len(os.Args) < 2 {
		if isGUIBinary() {
			if err := launchGUI(); err != nil {
				reportFatal(err)
				os.Exit(1)
			}
			return
		}
		printUsage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	switch cmd {
	case "run", "serve":
		if err := runRequested(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "service":
		if err := runService(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "install":
		must(winsvc.Install())
		fmt.Println("Cryptyd service installed")
	case "uninstall":
		must(winsvc.Uninstall())
		fmt.Println("Cryptyd service uninstalled")
	case "start":
		must(winsvc.Start())
		fmt.Println("Cryptyd service started")
	case "stop":
		must(winsvc.Stop())
		fmt.Println("Cryptyd service stopped")
	case "status":
		st := winsvc.Status()
		fmt.Printf("service=%s installed=%v running=%v state=%v\n", st["name"], st["installed"], st["running"], st["state"])
	case "gui":
		if err := launchGUI(); err != nil {
			reportFatal(err)
			os.Exit(1)
		}
	case "mcp":
		if err := runMCPStdio(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "version":
		fmt.Printf("%s %s\n", version.Name, version.Version)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Printf(`%s %s — Let's Encrypt ACME v2 client for Windows

Usage:
  cryptyd run         Run the service in the foreground
  cryptyd serve       Alias for run
  cryptyd service     Run under the Windows Service Control Manager
  cryptyd install     Install the Windows service
  cryptyd uninstall   Uninstall the Windows service
  cryptyd start       Start the Windows service
  cryptyd stop        Stop the Windows service
  cryptyd status      Show Windows service status
  cryptyd gui         Open the desktop GUI
  cryptyd mcp         Run the MCP stdio bridge for local agent clients
  cryptyd mcp --token-name <name>
  cryptyd mcp --token <secret>
  cryptyd version     Print version
`, version.Name, version.Version)
}

func runMCPStdio(args []string) error {
	st, err := store.OpenReadOnly(config.DataDir())
	if err != nil {
		return err
	}
	cfg := st.Settings()
	if !cfg.MCPEnabled {
		return fmt.Errorf("MCP server is disabled in Cryptyd settings")
	}
	token, err := resolveMCPStdioToken(st, args)
	if err != nil {
		return err
	}
	return mcp.ProxyStdio(os.Stdin, os.Stdout, mcp.EndpointURL(cfg), token)
}

func resolveMCPStdioToken(st *store.Store, args []string) (string, error) {
	var tokenName, tokenSecret string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--token-name":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--token-name requires a value")
			}
			tokenName = args[i+1]
			i++
		case "--token":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--token requires a value")
			}
			tokenSecret = args[i+1]
			i++
		default:
			return "", fmt.Errorf("unknown mcp argument %q", args[i])
		}
	}
	if tokenSecret != "" {
		return tokenSecret, nil
	}
	if tokenName != "" {
		tok, ok := st.FindMCPTokenByName(tokenName)
		if !ok {
			return "", fmt.Errorf("MCP token %q was not found", tokenName)
		}
		if !tok.Enabled {
			return "", fmt.Errorf("MCP token %q is disabled", tokenName)
		}
		return tok.Token, nil
	}
	if tok, ok := st.FirstEnabledMCPToken(); ok {
		return tok.Token, nil
	}
	return "", fmt.Errorf("no enabled MCP token is configured")
}

func runRequested() error {
	if useServiceDispatcher("run", winsvc.IsService()) || useServiceDispatcher("serve", winsvc.IsService()) {
		return runService()
	}
	return runForeground()
}

func useServiceDispatcher(cmd string, underSCM bool) bool {
	return underSCM && (cmd == "run" || cmd == "serve" || cmd == "service")
}

func runService() error {
	if winsvc.IsService() {
		return winsvc.Run(func(stop <-chan struct{}) error {
			return runUntil(stop)
		})
	}
	return runForeground()
}

func reportFatal(err error) {
	if err == nil {
		return
	}
	fmt.Fprintln(os.Stderr, err)
	showFatalDialog(fatalDialogMessage(err))
}

func fatalDialogMessage(err error) string {
	if err == nil {
		return ""
	}
	return "Cryptyd could not start:\n\n" + err.Error()
}

func runForeground() error {
	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		close(stop)
	}()
	return runUntil(stop)
}

func runUntil(stop <-chan struct{}) error {
	dataDir := config.DataDir()
	st, err := store.Open(dataDir)
	if err != nil {
		return err
	}
	log := logging.New()
	eng := engine.New(st, log)
	if v := os.Getenv("CRYPTYD_CLOUDFLARE_API"); v != "" {
		eng.CloudflareBase = v
	}
	if os.Getenv("CRYPTYD_SKIP_DNS_WAIT") == "1" {
		eng.SkipDNSWait = true
	}
	eng.StartScheduler()
	defer eng.Stop()

	web, err := fs.Sub(webFS, "web")
	if err != nil {
		return err
	}
	cfg := st.Settings()
	srv := &api.Server{
		Engine: eng,
		Store:  st,
		Log:    log,
		Web:    web,
		Demo:   os.Getenv("CRYPTYD_DEMO") == "1",
	}
	if srv.Demo {
		api.SeedDemo(st, log)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe(cfg.APIBind, cfg.APIPort) }()
	log.Info("%s %s started; data dir %s", version.Name, version.Version, dataDir)
	select {
	case <-stop:
		_ = srv.Shutdown()
		return nil
	case err := <-errCh:
		return err
	}
}

func launchGUI() error {
	return openGUI()
}

func isGUIBinary() bool {
	base := strings.ToLower(filepath.Base(os.Args[0]))
	return strings.Contains(base, "gui")
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
