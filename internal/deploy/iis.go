package deploy

import (
	"context"
	"fmt"
	"net"
	"strings"
	"unicode"

	"cryptyd/internal/store"
)

func ValidateIISBindIP(ip string) error {
	ip = strings.TrimSpace(ip)
	if ip == "" || ip == "*" {
		return nil
	}
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("bind_ip must be a real IP address or *")
	}
	return nil
}

func ValidateIISSiteName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("IIS site name is required")
	}
	for _, r := range name {
		if r < 32 || unicode.IsControl(r) {
			return fmt.Errorf("IIS site name contains invalid characters")
		}
	}
	return nil
}

func SiteNameAllowed(name string, discovered []IISSite) bool {
	for _, site := range discovered {
		if strings.EqualFold(site.Name, name) {
			return true
		}
	}
	return false
}

type IISBinding struct {
	Protocol           string `json:"protocol"`
	BindingInformation string `json:"bindingInformation"`
	SslFlags           int    `json:"sslFlags"`
	CertificateHash    string `json:"certificateHash,omitempty"`
}

type IISSite struct {
	Name     string       `json:"name"`
	ID       int          `json:"id,omitempty"`
	State    string       `json:"state,omitempty"`
	Bindings []IISBinding `json:"bindings,omitempty"`
}

type IISDiscovery struct {
	Available bool      `json:"available"`
	Platform  string    `json:"platform"`
	Message   string    `json:"message,omitempty"`
	Sites     []IISSite `json:"sites"`
}

func IISHostnames(cfg store.IISWorkflow, certHosts []string) []string {
	cfg.Normalize()
	switch cfg.HostnameMode {
	case "blank":
		return []string{""}
	case "specific":
		if len(cfg.Hostnames) == 0 {
			return []string{""}
		}
		return append([]string{}, cfg.Hostnames...)
	default:
		var out []string
		for _, h := range certHosts {
			h = strings.TrimSpace(h)
			if h != "" {
				out = append(out, h)
			}
		}
		if len(out) == 0 {
			return []string{""}
		}
		return out
	}
}

func BuildIISScript(cfg store.IISWorkflow, certHosts []string, pfxPath, password, thumbprint string) (string, error) {
	cfg.Normalize()
	if len(cfg.Sites) == 0 {
		return "", fmt.Errorf("at least one IIS website is required")
	}
	hosts := IISHostnames(cfg, certHosts)
	sni := 0
	if cfg.SNIEnabled() {
		sni = 1
	}
	if err := ValidateIISBindIP(cfg.BindIP); err != nil {
		return "", err
	}
	for _, site := range cfg.Sites {
		if err := ValidateIISSiteName(site); err != nil {
			return "", err
		}
	}
	payload, err := psJSON(map[string]any{
		"sites": cfg.Sites, "hostnames": hosts, "ip": cfg.BindIP, "port": cfg.Port,
		"sni": sni, "create": cfg.ShouldCreateBinding(), "storeName": cfg.Store,
		"thumb": strings.ToUpper(thumbprint), "pfxPath": pfxPath, "pfxPassword": password,
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$cfg = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s')) | ConvertFrom-Json
$sites = @($cfg.sites)
$hostnames = @($cfg.hostnames)
$ip = [string]$cfg.ip
$port = [int]$cfg.port
$sni = [int]$cfg.sni
$create = [bool]$cfg.create
$storeName = [string]$cfg.storeName
$thumb = [string]$cfg.thumb
$pfxPath = [string]$cfg.pfxPath
$pfxPassword = [string]$cfg.pfxPassword

function Import-CryptydCert {
  $pwd = ConvertTo-SecureString -String $pfxPassword -AsPlainText -Force
  $imported = Import-PfxCertificate -FilePath $pfxPath -CertStoreLocation ("Cert:\LocalMachine\" + $storeName) -Password $pwd -Exportable
  if (-not $imported) { throw 'Import-PfxCertificate failed' }
  if ($imported.Thumbprint) { return $imported.Thumbprint.ToUpper() }
  return $thumb
}

function Get-CryptydBinding($site, $info) {
  try {
    return Get-WebBinding -Name $site -Protocol https | Where-Object { $_.bindingInformation -eq $info }
  } catch {
    return $null
  }
}

$usedWebAdmin = $false
try {
  Import-Module WebAdministration -ErrorAction Stop
  $usedWebAdmin = $true
} catch {
  $appcmd = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
  if (-not (Test-Path $appcmd)) { throw 'IIS WebAdministration module and appcmd.exe are unavailable' }
}

$thumb = Import-CryptydCert
Write-Output ("Imported certificate thumbprint " + $thumb + " into LocalMachine\" + $storeName)

foreach ($site in $sites) {
  foreach ($hostname in $hostnames) {
    if ($hostname) { $info = ($ip + ':' + $port + ':' + $hostname) } else { $info = ($ip + ':' + $port + ':') }
    $sslFlags = 0
    if ($hostname -and $sni -eq 1) { $sslFlags = 1 }
    if ($usedWebAdmin) {
      $existing = Get-CryptydBinding $site $info
      if (-not $existing) {
        if (-not $create) { throw ("HTTPS binding " + $info + " was not found on site " + $site) }
        if ($hostname) {
          New-WebBinding -Name $site -Protocol https -IPAddress $ip -Port $port -HostHeader $hostname -SslFlags $sslFlags
        } else {
          New-WebBinding -Name $site -Protocol https -IPAddress $ip -Port $port
        }
        $existing = Get-CryptydBinding $site $info
      }
      if (-not $existing) { throw ("Unable to locate HTTPS binding " + $info + " on site " + $site) }
      if ($hostname) {
        try { Set-WebBinding -Name $site -BindingInformation $info -PropertyName sslFlags -Value $sslFlags } catch {}
      }
      $existing.AddSslCertificate($thumb, $storeName)
      Write-Output ("Bound " + $thumb + " to " + $site + " " + $info + " sslFlags=" + $sslFlags)
    } else {
      $appcmd = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
      $listed = & $appcmd list site "$site" /text:name
      if (-not $listed) { throw ("IIS site not found: " + $site) }
      $bindingArg = "protocol='https',bindingInformation='" + $info + "',sslFlags='" + $sslFlags + "'"
      $current = & $appcmd list site "$site" /text:bindings
      if ($current -notmatch [regex]::Escape($info)) {
        if (-not $create) { throw ("HTTPS binding " + $info + " was not found on site " + $site) }
        & $appcmd set site "$site" /+"bindings.[$bindingArg]"
      }
      $sslPath = 'IIS:\SslBindings\' + ($info -replace ':','!')
      if ($hostname) {
        $sslPath = 'IIS:\SslBindings\' + $hostname + '!' + $port
      } else {
        $sslPath = 'IIS:\SslBindings\' + $ip.Replace('*','0.0.0.0') + '!' + $port
      }
      if (Test-Path $sslPath) { Remove-Item $sslPath -Force }
      Get-Item ("Cert:\LocalMachine\" + $storeName + "\" + $thumb) | New-Item $sslPath | Out-Null
      Write-Output ("Bound " + $thumb + " to " + $site + " " + $info + " via appcmd")
    }
  }
}
`, payload), nil
}

func DeployIIS(ctx context.Context, runner Runner, cfg store.IISWorkflow, certHosts []string, art *Artifacts) (string, error) {
	if art == nil {
		return "", fmt.Errorf("certificate artifacts are required for IIS deployment")
	}
	thumb, err := ThumbprintSHA1(mustRead(art.CertPEM))
	if err != nil {
		// Fall back to fullchain if cert.pem is absent.
		thumb, err = ThumbprintSHA1(mustRead(art.FullchainPEM))
		if err != nil {
			return "", err
		}
	}
	script, err := BuildIISScript(cfg, certHosts, art.PFXPath, art.PFXPassword, thumb)
	if err != nil {
		return "", err
	}
	out, err := runnerOrDefault(runner).PowerShell(ctx, script)
	if err != nil {
		if out != "" {
			return out, fmt.Errorf("IIS binding failed: %w", err)
		}
		return out, fmt.Errorf("IIS binding failed: %w", err)
	}
	return out, nil
}

func mustRead(path string) []byte {
	b, _ := osReadFile(path)
	return b
}
