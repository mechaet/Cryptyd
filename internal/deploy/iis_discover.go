package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
)

const iisDiscoverScript = `
$ErrorActionPreference = 'Stop'
$sites = @()
try {
  Import-Module WebAdministration -ErrorAction Stop
  $sites = @(Get-Website | ForEach-Object {
    $site = $_
    $bindings = @(Get-WebBinding -Name $site.Name | Where-Object { $_.protocol -eq 'https' } | ForEach-Object {
      [pscustomobject]@{
        protocol = [string]$_.protocol
        bindingInformation = [string]$_.bindingInformation
        sslFlags = [int]($_.sslFlags)
        certificateHash = [string]$_.certificateHash
      }
    })
    [pscustomobject]@{
      name = [string]$site.Name
      id = [int]$site.ID
      state = [string]$site.State
      bindings = $bindings
    }
  })
} catch {
  $appcmd = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
  if (-not (Test-Path $appcmd)) { throw 'IIS is not installed or WebAdministration/appcmd is unavailable' }
  $sites = @(& $appcmd list site | ForEach-Object {
    if ($_ -match 'SITE\s+"([^"]+)"') {
      [pscustomobject]@{ name = $Matches[1]; id = 0; state = ''; bindings = @() }
    }
  })
}
$sites | ConvertTo-Json -Depth 6 -Compress
`

func DiscoverIIS(ctx context.Context, runner Runner) IISDiscovery {
	result := IISDiscovery{Platform: runtime.GOOS, Sites: []IISSite{}}
	if runtime.GOOS != "windows" && runner == nil {
		result.Message = "IIS website discovery requires Windows with IIS installed. You can still type site names manually."
		return result
	}
	out, err := runnerOrDefault(runner).PowerShell(ctx, iisDiscoverScript)
	if err != nil {
		result.Message = "IIS websites could not be discovered on this machine. You can still type site names manually. " + err.Error()
		return result
	}
	sites, err := parseIISSites(out)
	if err != nil {
		result.Message = "IIS discovery returned an unexpected response. You can still type site names manually."
		return result
	}
	result.Available = true
	result.Sites = sites
	if len(sites) == 0 {
		result.Message = "No IIS websites were found. You can still type a site name manually."
	}
	return result
}

func DemoIISDiscovery() IISDiscovery {
	return IISDiscovery{
		Available: true,
		Platform:  runtime.GOOS,
		Message:   "Select one or more IIS websites, or add a site name manually.",
		Sites: []IISSite{
			{
				Name:  "Default Web Site",
				ID:    1,
				State: "Started",
				Bindings: []IISBinding{{
					Protocol: "https", BindingInformation: "*:443:", SslFlags: 0,
				}},
			},
			{
				Name:  "RDWeb",
				ID:    2,
				State: "Started",
				Bindings: []IISBinding{{
					Protocol: "https", BindingInformation: "*:443:rdweb.example.com", SslFlags: 1, CertificateHash: "DEMO",
				}},
			},
			{
				Name:  "Contoso Portal",
				ID:    3,
				State: "Started",
				Bindings: []IISBinding{{
					Protocol: "https", BindingInformation: "*:443:portal.example.com", SslFlags: 1,
				}},
			},
		},
	}
}

func parseIISSites(raw string) ([]IISSite, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return []IISSite{}, nil
	}
	if strings.HasPrefix(raw, "{") {
		var one IISSite
		if err := json.Unmarshal([]byte(raw), &one); err != nil {
			return nil, err
		}
		if one.Name == "" {
			return []IISSite{}, nil
		}
		return []IISSite{one}, nil
	}
	var sites []IISSite
	if err := json.Unmarshal([]byte(raw), &sites); err != nil {
		return nil, fmt.Errorf("parse IIS sites: %w", err)
	}
	if sites == nil {
		sites = []IISSite{}
	}
	return sites, nil
}
