package deploy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

type mockFile struct {
	data []byte
	mode string
}

type mockSSHServer struct {
	Addr            string
	ClientKeyPEM    []byte
	HostFingerprint string

	mu             sync.Mutex
	files          map[string]mockFile
	commands       []string
	failApacheTest bool
	failNginxTest  bool
	listener       net.Listener
}

func startMockSSHServer() (*mockSSHServer, error) {
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		return nil, err
	}
	_, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	clientSigner, err := ssh.NewSignerFromKey(clientPriv)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(clientPriv, "")
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	srv := &mockSSHServer{
		Addr:            ln.Addr().String(),
		ClientKeyPEM:    pem.EncodeToMemory(block),
		HostFingerprint: ssh.FingerprintSHA256(hostSigner.PublicKey()),
		files:           map[string]mockFile{},
		listener:        ln,
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == string(clientSigner.PublicKey().Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("unknown key")
		},
	}
	cfg.AddHostKey(hostSigner)
	go srv.serve(cfg)
	return srv, nil
}

func (s *mockSSHServer) Close() {
	if s.listener != nil {
		_ = s.listener.Close()
	}
}

func (s *mockSSHServer) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.commands))
	copy(out, s.commands)
	return out
}

func (s *mockSSHServer) File(path string) (mockFile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.files[path]
	return f, ok
}

func (s *mockSSHServer) Put(path, mode, data string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[path] = mockFile{data: []byte(data), mode: mode}
}

func (s *mockSSHServer) serve(cfg *ssh.ServerConfig) {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn, cfg)
	}
}

func (s *mockSSHServer) handleConn(conn net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		_ = conn.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	for ch := range chans {
		if ch.ChannelType() != "session" {
			_ = ch.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		channel, requests, err := ch.Accept()
		if err != nil {
			continue
		}
		go s.handleSession(channel, requests)
	}
}

func (s *mockSSHServer) handleSession(channel ssh.Channel, requests <-chan *ssh.Request) {
	defer channel.Close()
	for req := range requests {
		if req.Type != "exec" {
			_ = req.Reply(false, nil)
			continue
		}
		var payload struct{ Command string }
		_ = ssh.Unmarshal(req.Payload, &payload)
		_ = req.Reply(true, nil)
		s.mu.Lock()
		s.commands = append(s.commands, payload.Command)
		s.mu.Unlock()
		stdout, stderr, code := s.exec(payload.Command, channel)
		if stdout != "" {
			_, _ = io.WriteString(channel, stdout)
		}
		if stderr != "" {
			_, _ = io.WriteString(channel.Stderr(), stderr)
		}
		_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
		return
	}
}

func parseInstallDest(cmd string) (string, string) {
	mode := "0644"
	if i := strings.Index(cmd, "sudo install -m "); i >= 0 {
		rest := cmd[i+len("sudo install -m "):]
		fields := strings.Fields(rest)
		if len(fields) > 0 {
			mode = fields[0]
		}
	}
	if i := strings.LastIndex(cmd, "sudo mv "); i >= 0 {
		parts := splitQuoted(strings.TrimPrefix(cmd[i:], "sudo mv "))
		if len(parts) == 2 {
			return parts[1], mode
		}
	}
	return "", mode
}

func (s *mockSSHServer) exec(cmd string, stdin io.Reader) (string, string, int) {
	cmd = strings.TrimSpace(cmd)
	switch {
	case cmd == "sudo -n true":
		return "", "", 0
	case strings.HasPrefix(cmd, "command -v "):
		return "/usr/sbin/apache2ctl\n/usr/sbin/nginx\n", "", 0
	case strings.Contains(cmd, "umask 077") && strings.Contains(cmd, "mktemp"):
		data, _ := io.ReadAll(stdin)
		dest, mode := parseInstallDest(cmd)
		if dest == "" {
			return "", "bad install script", 1
		}
		s.Put(dest, mode, string(data))
		return "", "", 0
	case strings.HasPrefix(cmd, "cat > "):
		dest := unquote(strings.TrimPrefix(cmd, "cat > "))
		data, _ := io.ReadAll(stdin)
		s.Put(dest, "0600", string(data))
		return "", "", 0
	case strings.HasPrefix(cmd, "sudo cat "):
		p := unquote(strings.TrimPrefix(cmd, "sudo cat "))
		f, ok := s.File(p)
		if !ok {
			return "", "missing " + p, 1
		}
		return string(f.data), "", 0
	case strings.HasPrefix(cmd, "sudo cp -a "):
		parts := splitQuoted(strings.TrimPrefix(cmd, "sudo cp -a "))
		if len(parts) != 2 {
			return "", "bad cp", 1
		}
		f, ok := s.File(parts[0])
		if !ok {
			return "", "missing " + parts[0], 1
		}
		s.Put(parts[1], f.mode, string(f.data))
		return "", "", 0
	case strings.HasPrefix(cmd, "sudo mkdir -p "):
		return "", "", 0
	case strings.HasPrefix(cmd, "sudo install -m "):
		rest := strings.TrimPrefix(cmd, "sudo install -m ")
		mode, remain, ok := strings.Cut(rest, " ")
		if !ok {
			return "", "bad install", 1
		}
		parts := splitQuoted(remain)
		if len(parts) != 2 {
			return "", "bad install paths", 1
		}
		f, exists := s.File(parts[0])
		if !exists {
			return "", "missing " + parts[0], 1
		}
		s.Put(parts[1], mode, string(f.data))
		return "", "", 0
	case strings.HasPrefix(cmd, "sudo mv "):
		parts := splitQuoted(strings.TrimPrefix(cmd, "sudo mv "))
		if len(parts) != 2 {
			return "", "bad mv", 1
		}
		f, ok := s.File(parts[0])
		if !ok {
			return "", "missing " + parts[0], 1
		}
		s.Put(parts[1], f.mode, string(f.data))
		s.mu.Lock()
		delete(s.files, parts[0])
		s.mu.Unlock()
		return "", "", 0
	case strings.HasPrefix(cmd, "sudo chmod "):
		parts := splitQuoted(strings.TrimPrefix(cmd, "sudo chmod "))
		if len(parts) != 2 {
			fields := strings.Fields(cmd)
			if len(fields) < 4 {
				return "", "bad chmod", 1
			}
			parts = []string{fields[2], unquote(fields[3])}
		}
		f, ok := s.File(parts[1])
		if !ok {
			return "", "missing", 1
		}
		s.Put(parts[1], parts[0], string(f.data))
		return "", "", 0
	case strings.HasPrefix(cmd, "rm -f "):
		for _, p := range splitQuoted(strings.TrimPrefix(cmd, "rm -f ")) {
			s.mu.Lock()
			delete(s.files, p)
			s.mu.Unlock()
		}
		return "", "", 0
	case cmd == "sudo apache2ctl configtest" || cmd == "sudo apachectl configtest" || cmd == "sudo httpd -t":
		if s.failApacheTest {
			return "", "Syntax error", 1
		}
		return "Syntax OK\n", "", 0
	case cmd == "sudo nginx -t":
		if s.failNginxTest {
			return "", "nginx: configuration file test failed", 1
		}
		return "nginx: configuration file test is successful\n", "", 0
	case strings.Contains(cmd, "reload") || strings.Contains(cmd, "graceful"):
		return "reloaded\n", "", 0
	default:
		return "", "unsupported command: " + cmd, 1
	}
}

func unquote(v string) string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "'") && strings.HasSuffix(v, "'") && len(v) >= 2 {
		return strings.ReplaceAll(v[1:len(v)-1], `'"'"'`, "'")
	}
	return v
}

func splitQuoted(v string) []string {
	var out []string
	var cur strings.Builder
	in := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '\'' {
			in = !in
			continue
		}
		if c == ' ' && !in {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func (s *mockSSHServer) HostPort() (string, int) {
	host, port, _ := net.SplitHostPort(s.Addr)
	var p int
	fmt.Sscanf(port, "%d", &p)
	return host, p
}
