package winsvc

import "strings"

// BuildServeArgs builds canonical CLI arguments passed to `serve` when hosted as a Windows Service.
func BuildServeArgs(listen, token, serviceName, tlsCert, tlsKey string) []string {
	args := []string{"serve", "--listen", listen, "--token", token}
	if strings.TrimSpace(serviceName) != "" {
		args = append(args, "--service-name", strings.TrimSpace(serviceName))
	}
	if strings.TrimSpace(tlsCert) != "" && strings.TrimSpace(tlsKey) != "" {
		args = append(args, "--tls-cert", strings.TrimSpace(tlsCert), "--tls-key", strings.TrimSpace(tlsKey))
	}
	return args
}
