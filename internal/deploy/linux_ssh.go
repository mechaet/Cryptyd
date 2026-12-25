package deploy

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path"
	"strings"
	"time"

	"cryptyd/internal/store"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type SSHTestResult struct {
	OK          bool     `json:"ok"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Sudo        bool     `json:"sudo"`
	Apache2     bool     `json:"apache2"`
	Nginx       bool     `json:"nginx"`
	Message     string   `json:"message,omitempty"`
	Detected    []string `json:"detected,omitempty"`
}

type linuxClient struct {
	client      *ssh.Client
	fingerprint string
}

func TestLinuxSSH(ctx context.Context, target store.LinuxSSHTarget) (SSHTestResult, error) {
	target.Normalize()
	cli, err := dialLinuxTest(ctx, target)
	if err != nil {
		return SSHTestResult{Message: err.Error()}, err
	}
	defer cli.Close()

	result := SSHTestResult{Fingerprint: cli.fingerprint}
	if _, err := cli.run(ctx, "sudo -n true"); err != nil {
		result.Message = "connected, but passwordless sudo failed: " + err.Error()
		return result, fmt.Errorf("%s", result.Message)
	}
	result.Sudo = true
	detect, _ := cli.run(ctx, "command -v apache2ctl || true; command -v apachectl || true; command -v httpd || true; command -v nginx || true")
	for _, line := range strings.Split(detect, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		result.Detected = append(result.Detected, line)
		base := path.Base(line)
		if base == "apache2ctl" || base == "apachectl" || base == "httpd" {
			result.Apache2 = true
		}
		if base == "nginx" {
			result.Nginx = true
		}
	}
	result.OK = true
	result.Message = "SSH connection succeeded and passwordless sudo is available"
	return result, nil
}

func DeployLinuxSSH(ctx context.Context, cfg store.LinuxSSHWorkflow, art *Artifacts, log Logger, certID string) (store.LinuxSSHWorkflow, string, error) {
	cfg.Normalize()
	if art == nil {
		return cfg, "", fmt.Errorf("certificate artifacts are required for Linux SSH deployment")
	}
	if len(cfg.Targets) == 0 {
		return cfg, "", fmt.Errorf("at least one Linux SSH target is required")
	}
	fullchain, err := os.ReadFile(art.FullchainPEM)
	if err != nil {
		return cfg, "", err
	}
	leaf, err := os.ReadFile(art.CertPEM)
	if err != nil {
		return cfg, "", err
	}
	key, err := os.ReadFile(art.KeyPEM)
	if err != nil {
		return cfg, "", err
	}
	chain, _ := os.ReadFile(art.ChainPEM)

	var outputs []string
	var failures []string
	now := time.Now().UTC()
	for i := range cfg.Targets {
		target := cfg.Targets[i]
		target.Normalize()
		out, updated, err := deployLinuxTarget(ctx, target, fullchain, leaf, key, chain)
		target = updated
		target.LastAt = now
		if err != nil {
			target.LastStatus = "failed"
			target.LastError = err.Error()
			failures = append(failures, target.Label()+": "+err.Error())
			logf(log, certID, "error", "Linux SSH target %s failed: %v %s", target.Label(), err, strings.TrimSpace(out))
		} else {
			target.LastStatus = "success"
			target.LastError = ""
			logf(log, certID, "info", "Linux SSH target %s completed: %s", target.Label(), strings.TrimSpace(out))
		}
		cfg.Targets[i] = target
		if strings.TrimSpace(out) != "" {
			outputs = append(outputs, target.Label()+": "+strings.TrimSpace(out))
		}
	}
	joined := strings.Join(outputs, "\n")
	if len(failures) > 0 {
		return cfg, joined, fmt.Errorf("%s", strings.Join(failures, "; "))
	}
	return cfg, joined, nil
}

func deployLinuxTarget(ctx context.Context, target store.LinuxSSHTarget, fullchain, leaf, key, chain []byte) (string, store.LinuxSSHTarget, error) {
	if target.Host == "" || target.Username == "" {
		return "", target, fmt.Errorf("host and username are required")
	}
	if target.CertPath == "" || target.KeyPath == "" {
		return "", target, fmt.Errorf("remote certificate and private key paths are required")
	}
	cli, err := dialLinux(ctx, target)
	if err != nil {
		return "", target, err
	}
	defer cli.Close()
	if target.HostFingerprint == "" && target.KnownHostsPath == "" {
		return "", target, fmt.Errorf("SSH host key is not pinned; run Test SSH connection, verify the SHA-256 fingerprint, and pin it before deployment")
	}

	var log bytes.Buffer
	if _, err := cli.run(ctx, "sudo -n true"); err != nil {
		return "", target, fmt.Errorf("passwordless sudo failed: %w", err)
	}

	certBytes := fullchain
	if strings.Contains(strings.ToLower(path.Base(target.CertPath)), "cert.pem") && !strings.Contains(strings.ToLower(target.CertPath), "fullchain") {
		certBytes = leaf
	}
	if err := cli.installFile(ctx, target.CertPath, certBytes, "0644"); err != nil {
		return log.String(), target, fmt.Errorf("upload certificate: %w", err)
	}
	fmt.Fprintf(&log, "installed certificate to %s\n", target.CertPath)
	if err := cli.installFile(ctx, target.KeyPath, key, "0600"); err != nil {
		return log.String(), target, fmt.Errorf("upload private key: %w", err)
	}
	fmt.Fprintf(&log, "installed private key to %s with mode 0600\n", target.KeyPath)
	if target.ChainPath != "" {
		chainBytes := chain
		if len(bytes.TrimSpace(chainBytes)) == 0 {
			chainBytes = fullchain
		}
		if err := cli.installFile(ctx, target.ChainPath, chainBytes, "0644"); err != nil {
			return log.String(), target, fmt.Errorf("upload chain: %w", err)
		}
		fmt.Fprintf(&log, "installed chain to %s\n", target.ChainPath)
	}

	if target.UpdateConfig {
		if target.ConfigPath == "" {
			return log.String(), target, fmt.Errorf("config path is required when config update is enabled")
		}
		out, err := updateRemoteConfig(ctx, cli, target)
		log.WriteString(out)
		if err != nil {
			return log.String(), target, err
		}
	} else if target.ReloadCommand != "" {
		out, err := cli.run(ctx, target.ReloadCommand)
		log.WriteString(out)
		if err != nil {
			return log.String(), target, fmt.Errorf("custom reload failed: %w", err)
		}
	}
	return log.String(), target, nil
}

func updateRemoteConfig(ctx context.Context, cli *linuxClient, target store.LinuxSSHTarget) (string, error) {
	var log bytes.Buffer
	current, err := cli.run(ctx, "sudo cat "+shellQuote(target.ConfigPath))
	if err != nil {
		return "", fmt.Errorf("read remote config: %w", err)
	}
	backup := target.ConfigPath + ".cryptyd-bak-" + time.Now().UTC().Format("20060102-150405")
	if _, err := cli.run(ctx, "sudo cp -a "+shellQuote(target.ConfigPath)+" "+shellQuote(backup)); err != nil {
		return "", fmt.Errorf("backup remote config: %w", err)
	}
	fmt.Fprintf(&log, "backed up %s to %s\n", target.ConfigPath, backup)

	patched := current
	switch target.WebServer {
	case "nginx":
		patched = PatchNginxConfig(current, target.CertPath, target.KeyPath)
	case "custom":
		patched = current
	default:
		patched = PatchApacheConfig(current, target.CertPath, target.KeyPath, target.ChainPath)
	}
	if err := cli.installFile(ctx, target.ConfigPath, []byte(patched), "0644"); err != nil {
		_, _ = cli.run(ctx, "sudo cp -a "+shellQuote(backup)+" "+shellQuote(target.ConfigPath))
		return log.String(), fmt.Errorf("write remote config: %w", err)
	}

	if target.WebServer != "custom" {
		if err := runConfigTest(ctx, cli, target.WebServer); err != nil {
			_, restoreErr := cli.run(ctx, "sudo cp -a "+shellQuote(backup)+" "+shellQuote(target.ConfigPath))
			if restoreErr != nil {
				return log.String(), fmt.Errorf("config test failed: %v; backup restore failed: %v", err, restoreErr)
			}
			fmt.Fprintf(&log, "config test failed; restored %s\n", backup)
			return log.String(), fmt.Errorf("config test failed and backup was restored: %w", err)
		}
		fmt.Fprintf(&log, "config test succeeded for %s\n", target.WebServer)
	}

	if err := reloadRemote(ctx, cli, target); err != nil {
		return log.String(), err
	}
	fmt.Fprintf(&log, "reloaded %s\n", target.WebServer)
	return log.String(), nil
}

func runConfigTest(ctx context.Context, cli *linuxClient, webServer string) error {
	var cmds []string
	if webServer == "nginx" {
		cmds = []string{"sudo nginx -t"}
	} else {
		cmds = []string{"sudo apache2ctl configtest", "sudo apachectl configtest", "sudo httpd -t"}
	}
	var last error
	for _, cmd := range cmds {
		if _, err := cli.run(ctx, cmd); err == nil {
			return nil
		} else {
			last = err
		}
	}
	return last
}

func reloadRemote(ctx context.Context, cli *linuxClient, target store.LinuxSSHTarget) error {
	if target.ReloadCommand != "" {
		_, err := cli.run(ctx, target.ReloadCommand)
		if err != nil {
			return fmt.Errorf("custom reload failed: %w", err)
		}
		return nil
	}
	var cmds []string
	switch target.WebServer {
	case "nginx":
		cmds = []string{"sudo systemctl reload nginx", "sudo nginx -s reload"}
	case "custom":
		return nil
	default:
		cmds = []string{"sudo systemctl reload apache2", "sudo apache2ctl graceful", "sudo apachectl graceful"}
	}
	var last error
	for _, cmd := range cmds {
		if _, err := cli.run(ctx, cmd); err == nil {
			return nil
		} else {
			last = err
		}
	}
	return fmt.Errorf("reload failed: %w", last)
}

func dialLinux(ctx context.Context, target store.LinuxSSHTarget) (*linuxClient, error) {
	return dialLinuxMode(ctx, target, false)
}

func dialLinuxTest(ctx context.Context, target store.LinuxSSHTarget) (*linuxClient, error) {
	return dialLinuxMode(ctx, target, true)
}

func dialLinuxMode(ctx context.Context, target store.LinuxSSHTarget, observeOnly bool) (*linuxClient, error) {
	if !observeOnly && target.HostFingerprint == "" && target.KnownHostsPath == "" && !target.InsecureSkipHostKey {
		return nil, fmt.Errorf("SSH host key is not pinned; run Test SSH connection, verify the SHA-256 fingerprint, and pin it before deployment")
	}
	signer, err := loadSSHSigner(target)
	if err != nil {
		return nil, err
	}
	var seen string
	var hostKeyCallback ssh.HostKeyCallback
	if observeOnly && target.HostFingerprint == "" && target.KnownHostsPath == "" && !target.InsecureSkipHostKey {
		hostKeyCallback = TestHostKeyCallback(&seen)
	} else {
		hostKeyCallback, err = hostKeyCallbackFn(target, &seen)
		if err != nil {
			return nil, err
		}
	}
	cfg := &ssh.ClientConfig{
		User:            target.Username,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hostKeyCallback,
		Timeout:         15 * time.Second,
	}
	addr := net.JoinHostPort(target.Host, fmt.Sprintf("%d", target.Port))
	d := net.Dialer{Timeout: 15 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ssh dial %s: %w", addr, err)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ssh handshake %s: %w", addr, err)
	}
	return &linuxClient{client: ssh.NewClient(c, chans, reqs), fingerprint: seen}, nil
}

func (c *linuxClient) Close() error {
	if c == nil || c.client == nil {
		return nil
	}
	return c.client.Close()
}

func (c *linuxClient) run(ctx context.Context, cmd string) (string, error) {
	session, err := c.client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	var stdout, stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr
	done := make(chan error, 1)
	go func() { done <- session.Run(cmd) }()
	select {
	case <-ctx.Done():
		_ = session.Close()
		return strings.TrimSpace(stdout.String() + stderr.String()), ctx.Err()
	case err := <-done:
		out := strings.TrimSpace(stdout.String() + "\n" + stderr.String())
		if err != nil {
			if out == "" {
				return out, fmt.Errorf("%s: %w", cmd, err)
			}
			return out, fmt.Errorf("%s: %v: %s", cmd, err, out)
		}
		return out, nil
	}
}

func RemoteInstallScript(dest, mode string) string {
	dir := path.Dir(dest)
	return "umask 077 && tmp=$(mktemp) && trap 'rm -f \"$tmp\"' EXIT && cat > \"$tmp\" && sudo mkdir -p " + shellQuote(dir) + " && sudo install -m " + mode + " \"$tmp\" " + shellQuote(dest+".cryptyd.tmp") + " && sudo mv " + shellQuote(dest+".cryptyd.tmp") + " " + shellQuote(dest)
}

func (c *linuxClient) installFile(ctx context.Context, dest string, data []byte, mode string) error {
	session, err := c.client.NewSession()
	if err != nil {
		return err
	}
	session.Stdin = bytes.NewReader(data)
	var stderr bytes.Buffer
	session.Stderr = &stderr
	runErr := session.Run(RemoteInstallScript(dest, mode))
	_ = session.Close()
	if runErr != nil {
		return fmt.Errorf("upload file: %v: %s", runErr, strings.TrimSpace(stderr.String()))
	}
	if mode == "0600" {
		if _, err := c.run(ctx, "sudo chmod 0600 "+shellQuote(dest)); err != nil {
			return err
		}
	}
	return nil
}

func loadSSHSigner(target store.LinuxSSHTarget) (ssh.Signer, error) {
	var pemBytes []byte
	switch {
	case strings.TrimSpace(target.PrivateKeyInline) != "":
		pemBytes = []byte(target.PrivateKeyInline)
	case target.PrivateKeyPath != "":
		if err := RejectUNCPath(target.PrivateKeyPath); err != nil {
			return nil, err
		}
		data, err := os.ReadFile(target.PrivateKeyPath)
		if err != nil {
			return nil, fmt.Errorf("read private key: %w", err)
		}
		pemBytes = data
	default:
		return nil, fmt.Errorf("an SSH private key path or inline key is required")
	}
	if looksLikePPK(pemBytes) {
		signer, err := ParsePPK(pemBytes, target.Passphrase)
		if err != nil {
			return nil, err
		}
		return signer, nil
	}
	if target.Passphrase != "" {
		signer, err := ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(target.Passphrase))
		if err != nil {
			return nil, fmt.Errorf("parse SSH private key: %w", err)
		}
		return signer, nil
	}
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("parse SSH private key: %w", err)
	}
	return signer, nil
}

func hostKeyCallbackFn(target store.LinuxSSHTarget, seen *string) (ssh.HostKeyCallback, error) {
	if target.InsecureSkipHostKey {
		return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			*seen = ssh.FingerprintSHA256(key)
			return nil
		}, nil
	}
	if target.HostFingerprint != "" {
		want := normalizeFingerprint(target.HostFingerprint)
		return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			got := ssh.FingerprintSHA256(key)
			*seen = got
			if normalizeFingerprint(got) != want {
				return fmt.Errorf("host key fingerprint mismatch: got %s", got)
			}
			return nil
		}, nil
	}
	if target.KnownHostsPath != "" {
		cb, err := knownhosts.New(target.KnownHostsPath)
		if err != nil {
			return nil, fmt.Errorf("known_hosts: %w", err)
		}
		return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			*seen = ssh.FingerprintSHA256(key)
			return cb(hostname, remote, key)
		}, nil
	}
	return nil, fmt.Errorf("SSH host key is not pinned; run Test SSH connection, verify the SHA-256 fingerprint, and pin it before deployment")
}

// TestHostKeyCallback records the presented fingerprint so an administrator can pin it.
func TestHostKeyCallback(seen *string) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		*seen = ssh.FingerprintSHA256(key)
		return nil
	}
}

func RejectUNCPath(p string) error {
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//") {
		return fmt.Errorf("UNC paths are not allowed for SSH private keys")
	}
	return nil
}

func normalizeFingerprint(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "SHA256:")
	v = strings.TrimPrefix(v, "sha256:")
	return strings.TrimRight(v, "=")
}

func shellQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", `'"'"'`) + "'"
}
