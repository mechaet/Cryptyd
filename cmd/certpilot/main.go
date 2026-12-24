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

	"certpilot/internal/api"
	"certpilot/internal/config"
	"certpilot/internal/engine"
	"certpilot/internal/logging"
	"certpilot/internal/store"
	"certpilot/internal/version"
	"certpilot/internal/winsvc"
)

//go:embed all:web
var webFS embed.FS

func main() {
	if len(os.Args) < 2 {
		if isGUIBinary() {
			if err := launchGUI(); err != nil {
				fmt.Fprintln(os.Stderr, err)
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
		if err := runForeground(); err != nil {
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
		fmt.Println("CertPilot service installed")
	case "uninstall":
		must(winsvc.Uninstall())
		fmt.Println("CertPilot service uninstalled")
	case "start":
		must(winsvc.Start())
		fmt.Println("CertPilot service started")
	case "stop":
		must(winsvc.Stop())
		fmt.Println("CertPilot service stopped")
	case "status":
		st := winsvc.Status()
		fmt.Printf("service=%s installed=%v running=%v state=%v\n", st["name"], st["installed"], st["running"], st["state"])
	case "gui":
		if err := launchGUI(); err != nil {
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
  certpilot run         Run the service in the foreground
  certpilot serve       Alias for run
  certpilot service     Run under the Windows Service Control Manager
  certpilot install     Install the Windows service
  certpilot uninstall   Uninstall the Windows service
  certpilot start       Start the Windows service
  certpilot stop        Stop the Windows service
  certpilot status      Show Windows service status
  certpilot gui         Open the desktop GUI
  certpilot version     Print version
`, version.Name, version.Version)
}

func runService() error {
	if winsvc.IsService() {
		return winsvc.Run(func(stop <-chan struct{}) error {
			return runUntil(stop)
		})
	}
	return runForeground()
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
	if v := os.Getenv("CERTPILOT_CLOUDFLARE_API"); v != "" {
		eng.CloudflareBase = v
	}
	if os.Getenv("CERTPILOT_SKIP_DNS_WAIT") == "1" {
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
		Demo:   os.Getenv("CERTPILOT_DEMO") == "1",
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
