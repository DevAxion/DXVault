package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/deploy"
)

func runDeployAgent(args []string) error {
	fs := flag.NewFlagSet("deploy-agent", flag.ContinueOnError)
	targetOS := fs.String("os", "linux", "target VM OS: linux or windows")
	transport := fs.String("transport", "auto", "transport: auto, ssh, or winrm")
	host := fs.String("host", "", "target VM IP or hostname")
	sshPort := fs.Int("ssh-port", 22, "SSH or WinRM port")
	user := fs.String("user", os.Getenv("DXVAULT_USER"), "SSH/WinRM username")
	password := fs.String("password", os.Getenv("DXVAULT_PASSWORD"), "SSH/WinRM password")
	agentBin := fs.String("agent-bin", "", "path to dxvault-agent binary matching target OS")
	agentPort := fs.Int("agent-port", 8444, "agent daemon listen port")
	token := fs.String("token", os.Getenv("DXVAULT_AGENT_TOKEN"), "bearer token")
	useTLS := fs.Bool("tls", false, "enable HTTPS TLS on Linux agent")
	svcName := fs.String("service-name", "", "optional service name override")
	asJSON := fs.Bool("json", false, "output JSON")
	timeout := fs.Duration("timeout", 4*time.Minute, "deploy timeout")

	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	startedAt := time.Now()
	spec := deploy.AgentDeploySpec{
		TargetOS:     *targetOS,
		Host:         *host,
		SSHPort:      *sshPort,
		Username:     *user,
		Password:     *password,
		AgentBinPath: *agentBin,
		AgentPort:    *agentPort,
		BearerToken:  *token,
		UseTLS:       *useTLS,
		ServiceName:  *svcName,
		OnProgress: func(doneBytes, totalBytes int64, percent float64) {
			elapsed := time.Since(startedAt).Seconds()
			var speed float64
			if elapsed > 0.1 && doneBytes > 0 {
				speed = float64(doneBytes) / (1024 * 1024) / elapsed
			}
			line, _ := json.Marshal(progressPayload{
				DiskIndex:      0,
				DiskLabel:      "Agent Deploy",
				BytesProcessed: doneBytes,
				TotalBytes:     totalBytes,
				Percent:        percent,
				SpeedMBs:       speed,
			})
			fmt.Fprintf(os.Stderr, "PROGRESS %s\n", line)
		},
	}

	tr := strings.ToLower(strings.TrimSpace(*transport))
	isWin := strings.EqualFold(strings.TrimSpace(*targetOS), "windows")
	useWinRM := isWin && (tr == "winrm" || (tr == "auto" && (*sshPort == 5985 || *sshPort == 5986)))

	var res deploy.AgentDeployResult
	var err error
	if useWinRM {
		res, err = deploy.DeployOverWinRM(ctx, spec)
	} else {
		res, err = deploy.DeployOverSSH(ctx, spec, nil)
	}
	if err != nil {
		return err
	}

	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(res)
	}
	fmt.Printf("Deployed %s (%s) -> %s\n", res.ServiceName, res.TargetOS, res.AgentURL)
	return nil
}
