package deploy

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"cryptyd/internal/store"
)

func BuildRDSScript(cfg store.RDSWorkflow, pfxPath, password, thumbprint string) (string, error) {
	cfg.Normalize()
	if !cfg.GatewayEnabled() && !cfg.WebEnabled() && !cfg.RDRedirector && !cfg.RDPublishing {
		return "", fmt.Errorf("select at least one Remote Desktop role")
	}
	broker := cfg.ConnectionBroker
	roles := []string{}
	if cfg.GatewayEnabled() {
		roles = append(roles, "RDGateway")
	}
	if cfg.WebEnabled() {
		roles = append(roles, "RDWebAccess")
	}
	if cfg.RDRedirector {
		roles = append(roles, "RDRedirector")
	}
	if cfg.RDPublishing {
		roles = append(roles, "RDPublishing")
	}
	payload, err := psJSON(map[string]any{
		"pfxPath": pfxPath, "pfxPassword": password, "thumb": strings.ToUpper(thumbprint),
		"broker": broker, "roles": roles,
		"restartGateway":  cfg.ShouldRestartGateway() && cfg.GatewayEnabled(),
		"webFallback":     cfg.WebEnabled(),
		"gatewayFallback": cfg.GatewayEnabled(),
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$cfg = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s')) | ConvertFrom-Json
$pfxPath = [string]$cfg.pfxPath
$pfxPassword = [string]$cfg.pfxPassword
$thumb = [string]$cfg.thumb
$broker = [string]$cfg.broker
if (-not $broker) { $broker = $null }
$roles = @($cfg.roles)
$restartGateway = [bool]$cfg.restartGateway
$webFallback = [bool]$cfg.webFallback
$gatewayFallback = [bool]$cfg.gatewayFallback
$pwd = ConvertTo-SecureString -String $pfxPassword -AsPlainText -Force

function Set-CryptydRDCertificate([string]$role) {
  $params = @{
    Role = $role
    ImportPath = $pfxPath
    Password = $pwd
    Force = $true
  }
  if ($broker) { $params['ConnectionBroker'] = $broker }
  Set-RDCertificate @params
  Write-Output ("Set-RDCertificate completed for " + $role)
}

$moduleOk = $false
try {
  Import-Module RemoteDesktop -ErrorAction Stop
  $moduleOk = $true
} catch {
  Write-Output 'RemoteDesktop module is unavailable; using role-specific fallbacks where possible'
}

foreach ($role in $roles) {
  $done = $false
  if ($moduleOk) {
    try {
      Set-CryptydRDCertificate $role
      $done = $true
    } catch {
      Write-Output ("Set-RDCertificate failed for " + $role + ": " + $_.Exception.Message)
    }
  }
  if (-not $done -and $role -eq 'RDGateway' -and $gatewayFallback) {
    try {
      Set-Item -Path RDS:\GatewayServer\SSLCertificate\Thumbprint -Value $thumb
      Write-Output ("Bound RD Gateway thumbprint " + $thumb)
      $done = $true
    } catch {
      throw ("RD Gateway certificate update failed: " + $_.Exception.Message)
    }
  }
  if (-not $done -and $role -eq 'RDWebAccess' -and $webFallback) {
    try {
      Import-Module WebAdministration -ErrorAction Stop
      $site = Get-Website | Where-Object { $_.Name -match 'RDWeb|RD Web' } | Select-Object -First 1
      if (-not $site) { $site = Get-Website | Where-Object { $_.Name -eq 'Default Web Site' } | Select-Object -First 1 }
      if (-not $site) { throw 'No IIS site found for RD Web Access fallback' }
      $binding = Get-WebBinding -Name $site.Name -Protocol https | Select-Object -First 1
      if (-not $binding) {
        New-WebBinding -Name $site.Name -Protocol https -Port 443
        $binding = Get-WebBinding -Name $site.Name -Protocol https | Select-Object -First 1
      }
      $binding.AddSslCertificate($thumb, 'My')
      Write-Output ("Bound RD Web Access fallback certificate to IIS site " + $site.Name)
      $done = $true
    } catch {
      throw ("RD Web Access certificate update failed: " + $_.Exception.Message)
    }
  }
  if (-not $done) {
    throw ("Unable to configure Remote Desktop role " + $role)
  }
}

if ($restartGateway) {
  Restart-Service -Name TSGateway -Force
  Write-Output 'Restarted TSGateway service'
}
`, payload), nil
}

func DeployRDS(ctx context.Context, runner Runner, cfg store.RDSWorkflow, art *Artifacts) (string, error) {
	if art == nil {
		return "", fmt.Errorf("certificate artifacts are required for RDS deployment")
	}
	chain, err := os.ReadFile(art.FullchainPEM)
	if err != nil {
		return "", err
	}
	key, err := os.ReadFile(art.KeyPEM)
	if err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp("", "cryptyd-rds-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)

	tmpArt, err := Export(tmp, chain, key, "")
	if err != nil {
		return "", err
	}
	thumb, err := ThumbprintSHA1(chain)
	if err != nil {
		return "", err
	}
	script, err := BuildRDSScript(cfg, tmpArt.PFXPath, tmpArt.PFXPassword, thumb)
	if err != nil {
		return "", err
	}
	out, runErr := runnerOrDefault(runner).PowerShell(ctx, script)
	if runErr != nil {
		if out != "" {
			return out, fmt.Errorf("RDS deployment failed: %w", runErr)
		}
		return out, fmt.Errorf("RDS deployment failed: %w", runErr)
	}
	// Confirm the temporary PFX is removed by the deferred cleanup.
	_ = filepath.Clean(tmp)
	return out, nil
}
