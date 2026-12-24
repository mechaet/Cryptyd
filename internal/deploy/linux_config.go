package deploy

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	apacheCertFile  = regexp.MustCompile(`(?im)^(\s*)SSLCertificateFile\s+\S+.*$`)
	apacheKeyFile   = regexp.MustCompile(`(?im)^(\s*)SSLCertificateKeyFile\s+\S+.*$`)
	apacheChainFile = regexp.MustCompile(`(?im)^(\s*)SSLCertificateChainFile\s+\S+.*$`)
	nginxCertFile   = regexp.MustCompile(`(?im)^(\s*)ssl_certificate\s+\S+;.*$`)
	nginxKeyFile    = regexp.MustCompile(`(?im)^(\s*)ssl_certificate_key\s+\S+;.*$`)
)

func PatchApacheConfig(content, certPath, keyPath, chainPath string) string {
	updated := content
	updated, certOK := replaceOrKeep(updated, apacheCertFile, fmt.Sprintf("${1}SSLCertificateFile %s", certPath))
	updated, keyOK := replaceOrKeep(updated, apacheKeyFile, fmt.Sprintf("${1}SSLCertificateKeyFile %s", keyPath))
	chainOK := true
	if chainPath != "" {
		updated, chainOK = replaceOrKeep(updated, apacheChainFile, fmt.Sprintf("${1}SSLCertificateChainFile %s", chainPath))
	}
	var extra []string
	if !certOK {
		extra = append(extra, "SSLCertificateFile "+certPath)
	}
	if !keyOK {
		extra = append(extra, "SSLCertificateKeyFile "+keyPath)
	}
	if chainPath != "" && !chainOK {
		extra = append(extra, "SSLCertificateChainFile "+chainPath)
	}
	return appendDirectives(updated, extra)
}

func PatchNginxConfig(content, certPath, keyPath string) string {
	updated := content
	updated, certOK := replaceOrKeep(updated, nginxCertFile, fmt.Sprintf("${1}ssl_certificate %s;", certPath))
	updated, keyOK := replaceOrKeep(updated, nginxKeyFile, fmt.Sprintf("${1}ssl_certificate_key %s;", keyPath))
	var extra []string
	if !certOK {
		extra = append(extra, "ssl_certificate "+certPath+";")
	}
	if !keyOK {
		extra = append(extra, "ssl_certificate_key "+keyPath+";")
	}
	return appendDirectives(updated, extra)
}

func replaceOrKeep(content string, re *regexp.Regexp, repl string) (string, bool) {
	if !re.MatchString(content) {
		return content, false
	}
	return re.ReplaceAllString(content, repl), true
}

func appendDirectives(content string, extra []string) string {
	if len(extra) == 0 {
		return content
	}
	trimmed := strings.TrimRight(content, "\n")
	if trimmed != "" {
		trimmed += "\n"
	}
	return trimmed + strings.Join(extra, "\n") + "\n"
}
