package deploy

import (
	"context"
	"fmt"
	"strings"
	"time"

	"cryptyd/internal/store"
)

type Logger interface {
	Cert(certID, level, format string, args ...any)
}

type WorkflowResult struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
	Output string `json:"output,omitempty"`
}

type PipelineResult struct {
	Results []WorkflowResult `json:"results"`
	Failed  bool             `json:"failed"`
}

type PipelineInput struct {
	CertID       string
	Hostnames    []string
	FriendlyName string
	InstallStore bool
	Artifacts    *Artifacts
	Config       store.PostProcessing
}

func RunPostProcessing(ctx context.Context, runner Runner, log Logger, in PipelineInput) (store.PostProcessing, PipelineResult) {
	cfg := in.Config
	cfg.Normalize()
	result := PipelineResult{}
	now := time.Now().UTC()

	if in.InstallStore || cfg.IIS.Enabled {
		storeName := "My"
		if cfg.IIS.Enabled && cfg.IIS.Store != "" {
			storeName = cfg.IIS.Store
		}
		if in.Artifacts != nil {
			if err := InstallWindowsStoreNamed(in.Artifacts.PFXPath, in.Artifacts.PFXPassword, in.FriendlyName, "My"); err != nil {
				logf(log, in.CertID, "warn", "certificate store install: %v", err)
			}
			if cfg.IIS.Enabled && storeName != "My" {
				if err := InstallWindowsStoreNamed(in.Artifacts.PFXPath, in.Artifacts.PFXPassword, in.FriendlyName, storeName); err != nil {
					logf(log, in.CertID, "warn", "certificate store install (%s): %v", storeName, err)
				}
			}
		}
	}

	if cfg.IIS.Enabled {
		out, err := DeployIIS(ctx, runner, cfg.IIS, in.Hostnames, in.Artifacts)
		cfg.IIS.LastAt = now
		if err != nil {
			cfg.IIS.LastStatus = "failed"
			cfg.IIS.LastError = err.Error()
			result.Failed = true
			result.Results = append(result.Results, WorkflowResult{Name: "iis", Status: "failed", Error: err.Error(), Output: out})
			logf(log, in.CertID, "error", "IIS post-processing failed: %v %s", err, strings.TrimSpace(out))
		} else {
			cfg.IIS.LastStatus = "success"
			cfg.IIS.LastError = ""
			result.Results = append(result.Results, WorkflowResult{Name: "iis", Status: "success", Output: out})
			logf(log, in.CertID, "info", "IIS post-processing completed: %s", strings.TrimSpace(out))
		}
	}

	if cfg.RDS.Enabled {
		out, err := DeployRDS(ctx, runner, cfg.RDS, in.Artifacts)
		cfg.RDS.LastAt = time.Now().UTC()
		if err != nil {
			cfg.RDS.LastStatus = "failed"
			cfg.RDS.LastError = err.Error()
			result.Failed = true
			result.Results = append(result.Results, WorkflowResult{Name: "rds", Status: "failed", Error: err.Error(), Output: out})
			logf(log, in.CertID, "error", "RDS post-processing failed: %v %s", err, strings.TrimSpace(out))
		} else {
			cfg.RDS.LastStatus = "success"
			cfg.RDS.LastError = ""
			result.Results = append(result.Results, WorkflowResult{Name: "rds", Status: "success", Output: out})
			logf(log, in.CertID, "info", "RDS post-processing completed: %s", strings.TrimSpace(out))
		}
	}

	if cfg.LinuxSSH.Enabled {
		updated, out, err := DeployLinuxSSH(ctx, cfg.LinuxSSH, in.Artifacts, log, in.CertID)
		cfg.LinuxSSH = updated
		cfg.LinuxSSH.LastAt = time.Now().UTC()
		if err != nil {
			cfg.LinuxSSH.LastStatus = "failed"
			cfg.LinuxSSH.LastError = err.Error()
			result.Failed = true
			result.Results = append(result.Results, WorkflowResult{Name: "linuxSsh", Status: "failed", Error: err.Error(), Output: out})
			logf(log, in.CertID, "error", "Linux SSH post-processing failed: %v %s", err, strings.TrimSpace(out))
		} else {
			cfg.LinuxSSH.LastStatus = "success"
			cfg.LinuxSSH.LastError = ""
			result.Results = append(result.Results, WorkflowResult{Name: "linuxSsh", Status: "success", Output: out})
			logf(log, in.CertID, "info", "Linux SSH post-processing completed: %s", strings.TrimSpace(out))
		}
	}

	return cfg, result
}

func logf(log Logger, certID, level, format string, args ...any) {
	if log == nil {
		return
	}
	log.Cert(certID, level, format, args...)
}

func PipelineError(result PipelineResult) error {
	if !result.Failed {
		return nil
	}
	var parts []string
	for _, r := range result.Results {
		if r.Status == "failed" {
			parts = append(parts, r.Name+": "+r.Error)
		}
	}
	return fmt.Errorf("%s", strings.Join(parts, "; "))
}
