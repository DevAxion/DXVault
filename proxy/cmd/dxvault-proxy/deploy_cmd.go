package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/deploy"
)

func runDeployAgent(args []string) error {
	fs := flag.NewFlagSet("deploy-agent", flag.ContinueOnError)
	targetOS := fs.String("os", "linux", "target VM OS: linux or windows")
	host := fs.String("host", "", "target VM IP or hostname")
	sshPort := fs.Int("ssh-port", 22, "SSH port")
	user := fs.String("user", os.Getenv("DXVAULT_USER"), "SSH username")
	password := fs.String("password", os.Getenv("DXVAULT_PASSWORD"), "SSH password")
	agentBin := fs.String("agent-bin", "", "path to dxvault-agent binary matching target OS")
	agentPort := fs.Int("agent-port", 8444, "agent daemon listen port")
	token := fs.String("token", os.Getenv("DXVAULT_AGENT_TOKEN"), "bearer token")
	useTLS := fs.Bool("tls", false, "enable HTTPS TLS on Linux agent")
	svcName := fs.String("service-name", "", "optional service name override")
	asJSON := fs.Bool("json", false, "output JSON")
	timeout := fs.Duration("timeout", 3*time.Minute, "deploy timeout")

	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	res, err := deploy.DeployOverSSH(ctx, deploy.AgentDeploySpec{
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
	}, nil)
	if err != nil {
		return err
	}

	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(res)
	}
	fmt.Printf("Deployed %s (%s) -> %s\n", res.ServiceName, res.TargetOS, res.AgentURL)
	return nil
}
