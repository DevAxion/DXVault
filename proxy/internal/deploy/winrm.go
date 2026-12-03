package deploy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

const (
	ntlmFlagUnicode      uint32 = 0x00000001
	ntlmFlagRequestTgt   uint32 = 0x00000004
	ntlmFlagSign         uint32 = 0x00000010
	ntlmFlagSeal         uint32 = 0x00000020
	ntlmFlagNTLM         uint32 = 0x00000200
	ntlmFlagAlwaysSign   uint32 = 0x00008000
	ntlmFlagExtSec       uint32 = 0x00080000
	ntlmFlag128          uint32 = 0x20000000
	ntlmFlagKeyExch      uint32 = 0x40000000
	ntlmFlag56           uint32 = 0x80000000
	winrmMultipartBound         = "Encrypted Boundary"
)

// DeployOverWinRM pushes dxvault-agent.exe to a Windows target over WS-Man HTTP (5985) or HTTPS (5986)
// using Negotiate (SPNEGO/NTLMv2 with HTTP-SPNEGO-session-encrypted sealing), NTLM, or Basic authentication,
// and registers the silent DXVaultAgent Windows Service.
func DeployOverWinRM(ctx context.Context, spec AgentDeploySpec) (AgentDeployResult, error) {
	host := strings.TrimSpace(spec.Host)
	if host == "" || strings.TrimSpace(spec.Username) == "" || strings.TrimSpace(spec.BearerToken) == "" {
		return AgentDeployResult{}, errors.New("host, username, and bearer token are required")
	}
	if _, err := os.Stat(spec.AgentBinPath); err != nil {
		return AgentDeployResult{}, fmt.Errorf("agent binary not found at %q: %w", spec.AgentBinPath, err)
	}

	winrmPort := spec.SSHPort
	if winrmPort <= 0 || winrmPort == 22 {
		winrmPort = 5985
	}
	agentPort := reqPositive(spec.AgentPort, 8444)
	svcName := strings.TrimSpace(spec.ServiceName)
	if svcName == "" {
		svcName = "DXVaultAgent"
	}

	scheme := "http"
	if winrmPort == 5986 {
		scheme = "https"
	}
	endpoint := fmt.Sprintf("%s://%s:%d/wsman", scheme, host, winrmPort)

	client := newWinRMClient(endpoint, spec.Username, spec.Password)
	defer client.close()

	emitDeployProgress(spec.OnProgress, 0, 0, 5)
	shellID, err := client.createShell(ctx)
	if err != nil {
		return AgentDeployResult{}, fmt.Errorf("WinRM %s: %w", endpoint, err)
	}
	defer func() {
		_ = client.deleteShell(context.Background(), shellID)
	}()

	installDir := `C:\Program Files\DXVault\agent`
	remoteExe := installDir + `\dxvault-agent.exe`

	emitDeployProgress(spec.OnProgress, 0, 0, 12)
	prepPS := fmt.Sprintf("Stop-Service -Name %s -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force -Path %s | Out-Null", psQuote(svcName), psQuote(installDir))
	if out, err := client.runPS(ctx, shellID, prepPS); err != nil {
		return AgentDeployResult{}, fmt.Errorf("create Windows agent dir over WinRM: %w (%s)", err, strings.TrimSpace(out))
	}

	if err := client.uploadFileChunked(ctx, shellID, spec.AgentBinPath, remoteExe, spec.OnProgress); err != nil {
		return AgentDeployResult{}, fmt.Errorf("upload Windows agent over WinRM: %w", err)
	}

	emitDeployProgress(spec.OnProgress, 0, 0, 92)
	ps := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$ruleName = "DXVault In-Guest Agent (%d)"
Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Out-Null
New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort %d -Profile Any -Action Allow | Out-Null
& %s install-service --listen "0.0.0.0:%d" --token %s --service-name %s
`, agentPort, agentPort, psQuote(remoteExe), agentPort, psQuote(spec.BearerToken), psQuote(svcName))

	out, err := client.runPS(ctx, shellID, ps)
	if err != nil {
		return AgentDeployResult{}, fmt.Errorf("install Windows Service over WinRM: %w (%s)", err, strings.TrimSpace(out))
	}
	emitDeployProgress(spec.OnProgress, 0, 0, 100)

	return AgentDeployResult{
		Status:      "ok",
		Host:        host,
		TargetOS:    "windows",
		Transport:   "winrm",
		ServiceName: svcName,
		AgentURL:    fmt.Sprintf("http://%s:%d", host, agentPort),
		Token:       spec.BearerToken,
		Log:         strings.TrimSpace(out),
	}, nil
}

func reqPositive(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

type winrmClient struct {
	endpoint string
	user     string
	password string
	http     *http.Client
	tr       *http.Transport
	useBasic bool
	sec      *ntlmSession
}

type ntlmSession struct {
	keyExch       bool
	clientSignKey []byte
	serverSignKey []byte
	clientSealRC4 *rc4.Cipher
	serverSealRC4 *rc4.Cipher
	clientSeq     uint32
}

func newWinRMClient(endpoint, user, password string) *winrmClient {
	tr := &http.Transport{
		MaxIdleConns:        1,
		MaxIdleConnsPerHost: 1,
		MaxConnsPerHost:     1,
		IdleConnTimeout:     90 * time.Second,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // self-signed WinRM certs
	}
	return &winrmClient{
		endpoint: endpoint,
		user:     user,
		password: password,
		tr:       tr,
		http: &http.Client{
			Timeout:   60 * time.Second,
			Transport: tr,
		},
	}
}

func (c *winrmClient) close() {
	if c.tr != nil {
		c.tr.CloseIdleConnections()
	}
}

func (c *winrmClient) createShell(ctx context.Context) (string, error) {
	msgID := newUUID()
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
            xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:To>%s</a:To>
    <w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>
    <a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>
    <a:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/transfer/Create</a:Action>
    <w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize>
    <a:MessageID>uuid:%s</a:MessageID>
    <w:OperationTimeout>PT60S</w:OperationTimeout>
  </s:Header>
  <s:Body>
    <rsp:Shell>
      <rsp:InputStreams>stdin</rsp:InputStreams>
      <rsp:OutputStreams>stdout stderr</rsp:OutputStreams>
    </rsp:Shell>
  </s:Body>
</s:Envelope>`, xmlEscape(c.endpoint), msgID)

	resp, err := c.doSOAP(ctx, body)
	if err != nil {
		return "", err
	}
	id := extractTagValue(resp, "ShellId")
	if id == "" {
		return "", fmt.Errorf("WinRM did not return ShellId: %s", truncateStr(resp, 300))
	}
	return id, nil
}

func (c *winrmClient) runPS(ctx context.Context, shellID, script string) (string, error) {
	return c.runCommand(ctx, shellID, "powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encodePSCommand(script))
}

func (c *winrmClient) runCommand(ctx context.Context, shellID, command string, args ...string) (string, error) {
	cmdID, err := c.startCommand(ctx, shellID, command, args...)
	if err != nil {
		return "", err
	}
	defer func() {
		_ = c.signalTerminate(context.Background(), shellID, cmdID)
	}()
	return c.receiveCommand(ctx, shellID, cmdID)
}

func (c *winrmClient) startCommand(ctx context.Context, shellID, command string, args ...string) (string, error) {
	msgID := newUUID()
	var argXML strings.Builder
	for _, a := range args {
		argXML.WriteString("<rsp:Arguments>")
		argXML.WriteString(xmlEscape(a))
		argXML.WriteString("</rsp:Arguments>")
	}
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
            xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:To>%s</a:To>
    <w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>
    <a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>
    <a:Action s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command</a:Action>
    <w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize>
    <a:MessageID>uuid:%s</a:MessageID>
    <w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet>
    <w:OperationTimeout>PT60S</w:OperationTimeout>
  </s:Header>
  <s:Body>
    <rsp:CommandLine>
      <rsp:Command>%s</rsp:Command>
      %s
    </rsp:CommandLine>
  </s:Body>
</s:Envelope>`, xmlEscape(c.endpoint), msgID, xmlEscape(shellID), xmlEscape(command), argXML.String())

	resp, err := c.doSOAP(ctx, body)
	if err != nil {
		return "", err
	}
	cmdID := extractTagValue(resp, "CommandId")
	if cmdID == "" {
		return "", fmt.Errorf("WinRM did not return CommandId: %s", truncateStr(resp, 300))
	}
	return cmdID, nil
}

func (c *winrmClient) receiveCommand(ctx context.Context, shellID, cmdID string) (string, error) {
	var outBuf, errBuf bytes.Buffer
	for {
		rcvBody := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
            xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:To>%s</a:To>
    <w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>
    <a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>
    <a:Action s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive</a:Action>
    <w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize>
    <a:MessageID>uuid:%s</a:MessageID>
    <w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet>
    <w:OperationTimeout>PT60S</w:OperationTimeout>
  </s:Header>
  <s:Body>
    <rsp:Receive>
      <rsp:DesiredStream CommandId="%s">stdout stderr</rsp:DesiredStream>
    </rsp:Receive>
  </s:Body>
</s:Envelope>`, xmlEscape(c.endpoint), newUUID(), xmlEscape(shellID), xmlEscape(cmdID))

		rResp, rErr := c.doSOAP(ctx, rcvBody)
		if rErr != nil {
			return outBuf.String() + "\n" + errBuf.String(), rErr
		}

		stdoutPart, stderrPart, done, exitCode := parseReceiveResponse(rResp)
		outBuf.Write(stdoutPart)
		errBuf.Write(stderrPart)
		if done {
			combined := strings.TrimSpace(outBuf.String() + "\n" + errBuf.String())
			if exitCode != 0 {
				return combined, fmt.Errorf("remote exit code %d", exitCode)
			}
			return combined, nil
		}
	}
}

func (c *winrmClient) sendStdin(ctx context.Context, shellID, cmdID string, data []byte, end bool) error {
	endAttr := ""
	if end {
		endAttr = ` End="true"`
	}
	b64 := base64.StdEncoding.EncodeToString(data)
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
            xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:To>%s</a:To>
    <w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>
    <a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>
    <a:Action s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Send</a:Action>
    <w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize>
    <a:MessageID>uuid:%s</a:MessageID>
    <w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet>
    <w:OperationTimeout>PT60S</w:OperationTimeout>
  </s:Header>
  <s:Body>
    <rsp:Send>
      <rsp:Stream Name="stdin" CommandId="%s"%s>%s</rsp:Stream>
    </rsp:Send>
  </s:Body>
</s:Envelope>`, xmlEscape(c.endpoint), newUUID(), xmlEscape(shellID), xmlEscape(cmdID), endAttr, b64)
	_, err := c.doSOAP(ctx, body)
	return err
}

func (c *winrmClient) uploadFileChunked(
	ctx context.Context,
	shellID, localPath, remotePath string,
	onProgress func(doneBytes, totalBytes int64, percent float64),
) error {
	raw, err := os.ReadFile(localPath)
	if err != nil {
		return err
	}

	// Stream chunks over WS-Man Send stdin into a single short PowerShell process
	// so command lines stay tiny (<500 chars) and avoid Windows 32 KB CreateProcess limit.
	ps := fmt.Sprintf(
		"$in=[Console]::In;$fs=[IO.File]::Create(%s);try{while(($l=$in.ReadLine()) -ne $null){if($l -eq 'DXV_EOF'){break};if($l.Length -gt 0){$b=[Convert]::FromBase64String($l);$fs.Write($b,0,$b.Length)}}}finally{$fs.Dispose()}",
		psQuote(remotePath),
	)
	cmdID, err := c.startCommand(ctx, shellID, "powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encodePSCommand(ps))
	if err != nil {
		return err
	}
	defer func() {
		_ = c.signalTerminate(context.Background(), shellID, cmdID)
	}()

	// 36 KB raw -> 48 KB base64 line -> ~65 KB WS-Man Send envelope (well under 150 KB MaxEnvelopeSize).
	const chunkSize = 36 * 1024
	total := int64(len(raw))
	lastEmit := time.Time{}
	if len(raw) == 0 {
		if err := c.sendStdin(ctx, shellID, cmdID, []byte("DXV_EOF\n"), true); err != nil {
			return err
		}
	} else {
		for off := 0; off < len(raw); off += chunkSize {
			end := min(off+chunkSize, len(raw))
			isLast := end == len(raw)
			line := base64.StdEncoding.EncodeToString(raw[off:end]) + "\n"
			if isLast {
				line += "DXV_EOF\n"
			}
			if err := c.sendStdin(ctx, shellID, cmdID, []byte(line), isLast); err != nil {
				return fmt.Errorf("stdin chunk %d/%d: %w", off, len(raw), err)
			}
			if onProgress != nil && (time.Since(lastEmit) >= 500*time.Millisecond || isLast) {
				lastEmit = time.Now()
				pct := 15.0
				if total > 0 {
					pct = 15.0 + (float64(end)/float64(total))*75.0
				}
				onProgress(int64(end), total, pct)
			}
		}
	}

	if out, err := c.receiveCommand(ctx, shellID, cmdID); err != nil {
		return fmt.Errorf("finalize remote write: %w (%s)", err, out)
	}
	return nil
}

func (c *winrmClient) signalTerminate(ctx context.Context, shellID, cmdID string) error {
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
            xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:To>%s</a:To>
    <w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>
    <a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>
    <a:Action s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal</a:Action>
    <w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize>
    <a:MessageID>uuid:%s</a:MessageID>
    <w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet>
  </s:Header>
  <s:Body>
    <rsp:Signal CommandId="%s"><rsp:Code>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/signal/terminate</rsp:Code></rsp:Signal>
  </s:Body>
</s:Envelope>`, xmlEscape(c.endpoint), newUUID(), xmlEscape(shellID), xmlEscape(cmdID))
	_, err := c.doSOAP(ctx, body)
	return err
}

func (c *winrmClient) deleteShell(ctx context.Context, shellID string) error {
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">
  <s:Header>
    <a:To>%s</a:To>
    <w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>
    <a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>
    <a:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete</a:Action>
    <w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize>
    <a:MessageID>uuid:%s</a:MessageID>
    <w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet>
  </s:Header>
  <s:Body/>
</s:Envelope>`, xmlEscape(c.endpoint), newUUID(), xmlEscape(shellID))
	_, err := c.doSOAP(ctx, body)
	return err
}

func (c *winrmClient) doSOAP(ctx context.Context, soapBody string) (string, error) {
	if c.useBasic {
		return c.sendPlainSOAP(ctx, soapBody, "Basic "+base64.StdEncoding.EncodeToString([]byte(c.user+":"+c.password)))
	}

	if c.sec != nil {
		status, respCT, rawBody, err := c.postSealed(ctx, soapBody, "")
		if err == nil && status >= 200 && status < 300 {
			return c.decodeResponseBody(respCT, rawBody)
		}
		if err != nil {
			return "", err
		}
		if status != http.StatusUnauthorized {
			return c.formatErrorStatus(status, respCT, rawBody)
		}
		// Persistent socket recycled by server; reset NTLM session and re-authenticate.
		c.sec = nil
	}

	return c.authenticateAndSend(ctx, soapBody)
}

func (c *winrmClient) authenticateAndSend(ctx context.Context, soapBody string) (string, error) {
	// Probe supported auth scheme (Negotiate vs NTLM vs Basic) using SPNEGO-wrapped Type 1 first.
	t1 := buildNTLMType1()
	scheme := "Negotiate"
	authVal := scheme + " " + base64.StdEncoding.EncodeToString(wrapSPNEGOInit(t1))

	status, hdr, _, bodyBytes, err := c.rawPost(ctx, "application/soap+xml;charset=UTF-8", nil, authVal)
	if err != nil {
		return "", err
	}
	if status >= 200 && status < 300 {
		return string(bodyBytes), nil
	}

	if status == http.StatusUnauthorized {
		authHdrs := hdr.Values("Www-Authenticate")
		chalScheme, chalToken := pickChallenge(authHdrs)

		// If server only lists NTLM (not Negotiate) and ignored our Negotiate Type1, retry with raw NTLM Type1.
		if chalScheme == "NTLM" && len(chalToken) == 0 {
			scheme = "NTLM"
			status, hdr, _, bodyBytes, err = c.rawPost(ctx, "application/soap+xml;charset=UTF-8", nil, "NTLM "+base64.StdEncoding.EncodeToString(t1))
			if err != nil {
				return "", err
			}
			authHdrs = hdr.Values("Www-Authenticate")
			chalScheme, chalToken = pickChallenge(authHdrs)
		}

		if len(chalToken) > 0 {
			type2 := extractNTLMSSP(chalToken)
			if len(type2) >= 32 {
				t3, sess, err := buildNTLMType3AndSession(type2, c.user, c.password)
				if err != nil {
					return "", err
				}
				c.sec = sess

				var t3Wire []byte
				if strings.EqualFold(chalScheme, "Negotiate") {
					t3Wire = wrapSPNEGOResp(t3)
				} else {
					t3Wire = t3
				}
				t3Hdr := chalScheme + " " + base64.StdEncoding.EncodeToString(t3Wire)

				// Over HTTP (5985), seal payload with HTTP-SPNEGO-session-encrypted so AllowUnencrypted=false succeeds.
				// Over HTTPS (5986), TLS already encrypts the channel (WinRM HTTPS rejects double multipart sealing on some builds).
				if strings.HasPrefix(c.endpoint, "http://") {
					st, rCT, rRaw, pErr := c.postSealed(ctx, soapBody, t3Hdr)
					if pErr != nil {
						return "", pErr
					}
					if st >= 200 && st < 300 {
						return c.decodeResponseBody(rCT, rRaw)
					}
					return c.formatErrorStatus(st, rCT, rRaw)
				}
				return c.sendPlainSOAP(ctx, soapBody, t3Hdr)
			}
		}

		for _, h := range authHdrs {
			if strings.Contains(strings.ToLower(h), "basic") {
				c.useBasic = true
				return c.sendPlainSOAP(ctx, soapBody, "Basic "+base64.StdEncoding.EncodeToString([]byte(c.user+":"+c.password)))
			}
		}
		return "", fmt.Errorf("WinRM 401 Unauthorized (istifadəçi adı/şifrə səhvdir və ya auth metodu uyğun gəlmir: %s)", strings.Join(authHdrs, "; "))
	}

	return "", fmt.Errorf("WinRM HTTP %d: %s", status, truncateStr(string(bodyBytes), 300))
}

func pickChallenge(hdrs []string) (scheme string, token []byte) {
	var fallbackScheme string
	for _, h := range hdrs {
		for _, part := range strings.Split(h, ",") {
			p := strings.TrimSpace(part)
			for _, candidate := range []string{"Negotiate", "NTLM"} {
				if strings.EqualFold(p, candidate) {
					if fallbackScheme == "" {
						fallbackScheme = candidate
					}
				} else if len(p) > len(candidate)+1 && strings.EqualFold(p[:len(candidate)], candidate) && p[len(candidate)] == ' ' {
					if tok, err := base64.StdEncoding.DecodeString(strings.TrimSpace(p[len(candidate)+1:])); err == nil && len(tok) > 0 {
						return candidate, tok
					}
				}
			}
		}
	}
	return fallbackScheme, nil
}

func (c *winrmClient) postSealed(ctx context.Context, soapBody, authHeader string) (int, string, []byte, error) {
	plain := []byte(soapBody)
	sealed, sig := c.sec.seal(plain)

	var body bytes.Buffer
	fmt.Fprintf(&body, "--%s\r\n", winrmMultipartBound)
	body.WriteString("Content-Type: application/HTTP-SPNEGO-session-encrypted\r\n")
	fmt.Fprintf(&body, "OriginalContent: type=application/soap+xml;charset=UTF-8;Length=%d\r\n", len(plain))
	fmt.Fprintf(&body, "--%s\r\n", winrmMultipartBound)
	body.WriteString("Content-Type: application/octet-stream\r\n")
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(sig)))
	body.Write(lenBuf[:])
	body.Write(sig)
	body.Write(sealed)
	fmt.Fprintf(&body, "--%s--\r\n", winrmMultipartBound)

	ct := fmt.Sprintf(`multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="%s"`, winrmMultipartBound)
	st, _, rCT, rBytes, err := c.rawPost(ctx, ct, body.Bytes(), authHeader)
	return st, rCT, rBytes, err
}

func (c *winrmClient) decodeResponseBody(respCT string, rawBody []byte) (string, error) {
	if strings.Contains(strings.ToLower(respCT), "multipart/encrypted") && c.sec != nil {
		plain, err := unwrapAndUnsealWinRM(respCT, rawBody, c.sec)
		if err != nil {
			return "", err
		}
		return string(plain), nil
	}
	return string(rawBody), nil
}

func (c *winrmClient) formatErrorStatus(status int, respCT string, rawBody []byte) (string, error) {
	text := string(rawBody)
	if decoded, err := c.decodeResponseBody(respCT, rawBody); err == nil {
		text = decoded
	}
	if status == http.StatusUnauthorized {
		return "", errors.New("WinRM 401 Unauthorized (istifadəçi adı/şifrə səhvdir və ya hesabda WinRM icazəsi yoxdur)")
	}
	if fault := extractTagValue(text, "Text"); fault != "" {
		return "", fmt.Errorf("WinRM SOAP xətası (%d): %s", status, fault)
	}
	return "", fmt.Errorf("WinRM HTTP %d: %s", status, truncateStr(text, 300))
}

func (c *winrmClient) sendPlainSOAP(ctx context.Context, soapBody, authHeader string) (string, error) {
	status, _, respCT, bodyBytes, err := c.rawPost(ctx, "application/soap+xml;charset=UTF-8", []byte(soapBody), authHeader)
	if err != nil {
		return "", err
	}
	if status >= 200 && status < 300 {
		return c.decodeResponseBody(respCT, bodyBytes)
	}
	return c.formatErrorStatus(status, respCT, bodyBytes)
}

func (c *winrmClient) rawPost(ctx context.Context, contentType string, bodyBytes []byte, authHeader string) (int, http.Header, string, []byte, error) {
	var bodyReader io.Reader
	if bodyBytes != nil {
		bodyReader = bytes.NewReader(bodyBytes)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bodyReader)
	if err != nil {
		return 0, nil, "", nil, err
	}
	req.Header.Set("Content-Type", contentType)
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, "", nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	return resp.StatusCode, resp.Header, resp.Header.Get("Content-Type"), raw, err
}

func unwrapAndUnsealWinRM(contentType string, rawBody []byte, sec *ntlmSession) ([]byte, error) {
	bound := winrmMultipartBound
	for _, part := range strings.Split(contentType, ";") {
		p := strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToLower(p), "boundary=") {
			bound = strings.Trim(p[len("boundary="):], `"`)
			break
		}
	}
	marker := []byte("--" + bound)
	idx := bytes.Index(rawBody, []byte("Content-Type: application/octet-stream"))
	if idx < 0 {
		return nil, fmt.Errorf("malformed encrypted WinRM response: missing octet-stream part")
	}
	rest := rawBody[idx:]
	eol := bytes.Index(rest, []byte("\r\n"))
	if eol < 0 {
		return nil, errors.New("malformed encrypted WinRM response: missing header EOL")
	}
	payload := rest[eol+2:]
	if bytes.HasPrefix(payload, []byte("\r\n")) {
		payload = payload[2:]
	}
	if endIdx := bytes.LastIndex(payload, append([]byte("--"+bound), []byte("--")...)); endIdx >= 0 {
		payload = payload[:endIdx]
	} else if endIdx := bytes.LastIndex(payload, marker); endIdx >= 0 {
		payload = payload[:endIdx]
	}
	if len(payload) < 20 {
		return nil, fmt.Errorf("encrypted WinRM payload too short (%d bytes)", len(payload))
	}
	sigLen := int(binary.LittleEndian.Uint32(payload[0:4]))
	if sigLen < 16 || 4+sigLen > len(payload) {
		return nil, fmt.Errorf("invalid NTLM signature length %d", sigLen)
	}
	sig := payload[4 : 4+sigLen]
	cipher := payload[4+sigLen:]
	return sec.unseal(sig, cipher)
}

func (s *ntlmSession) seal(plain []byte) (sealed, sig []byte) {
	sealed = make([]byte, len(plain))
	s.clientSealRC4.XORKeyStream(sealed, plain)

	macIn := make([]byte, 4+len(plain))
	binary.LittleEndian.PutUint32(macIn[0:4], s.clientSeq)
	copy(macIn[4:], plain)
	digest := hmacMD5(s.clientSignKey, macIn)[:8]
	if s.keyExch {
		s.clientSealRC4.XORKeyStream(digest, digest)
	}

	sig = make([]byte, 16)
	binary.LittleEndian.PutUint32(sig[0:4], 1)
	copy(sig[4:12], digest)
	binary.LittleEndian.PutUint32(sig[12:16], s.clientSeq)
	s.clientSeq++
	return sealed, sig
}

func (s *ntlmSession) unseal(sig, cipher []byte) ([]byte, error) {
	plain := make([]byte, len(cipher))
	s.serverSealRC4.XORKeyStream(plain, cipher)

	gotDigest := make([]byte, 8)
	copy(gotDigest, sig[4:12])
	if s.keyExch {
		s.serverSealRC4.XORKeyStream(gotDigest, gotDigest)
	}

	srvSeq := binary.LittleEndian.Uint32(sig[12:16])
	macIn := make([]byte, 4+len(plain))
	binary.LittleEndian.PutUint32(macIn[0:4], srvSeq)
	copy(macIn[4:], plain)
	wantDigest := hmacMD5(s.serverSignKey, macIn)[:8]
	if !bytes.Equal(gotDigest, wantDigest) {
		return nil, errors.New("WinRM response NTLM signature verification failed")
	}
	return plain, nil
}

func buildNTLMType1() []byte {
	flags := ntlmFlagUnicode | ntlmFlagRequestTgt | ntlmFlagSign | ntlmFlagSeal |
		ntlmFlagNTLM | ntlmFlagAlwaysSign | ntlmFlagExtSec | ntlmFlag128 | ntlmFlagKeyExch | ntlmFlag56
	b := make([]byte, 32)
	copy(b[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:12], 1)
	binary.LittleEndian.PutUint32(b[12:16], flags)
	return b
}

func buildNTLMType3AndSession(type2 []byte, rawUser, password string) ([]byte, *ntlmSession, error) {
	var challenge [8]byte
	copy(challenge[:], type2[24:32])
	srvFlags := binary.LittleEndian.Uint32(type2[20:24])
	hasKeyExch := (srvFlags & ntlmFlagKeyExch) != 0

	var targetInfo []byte
	if len(type2) >= 48 {
		tiLen := int(binary.LittleEndian.Uint16(type2[40:42]))
		tiOff := int(binary.LittleEndian.Uint32(type2[44:48]))
		if tiLen > 0 && tiOff >= 48 && tiOff+tiLen <= len(type2) {
			targetInfo = type2[tiOff : tiOff+tiLen]
		}
	}

	domain, user := splitWinUser(rawUser)
	userUTF16 := toUTF16LE(user)
	domUTF16 := toUTF16LE(domain)
	wsUTF16 := toUTF16LE("DXVAULT")

	ntHash := ntowfv1(password)
	ntv2Hash := hmacMD5(ntHash, toUTF16LE(strings.ToUpper(user)+domain))

	var clientChal [8]byte
	_, _ = rand.Read(clientChal[:])
	ft := uint64(time.Now().UnixNano()/100) + 116444736000000000

	blob := make([]byte, 28+len(targetInfo)+4)
	blob[0] = 0x01
	blob[1] = 0x01
	binary.LittleEndian.PutUint64(blob[8:16], ft)
	copy(blob[16:24], clientChal[:])
	copy(blob[28:], targetInfo)

	ntProof := hmacMD5(ntv2Hash, append(append([]byte{}, challenge[:]...), blob...))
	ntResp := append(ntProof, blob...)
	lmResp := make([]byte, 24)

	sessionBaseKey := hmacMD5(ntv2Hash, ntProof)
	exportedSessionKey := sessionBaseKey
	var encRandomKey []byte
	if hasKeyExch {
		exportedSessionKey = make([]byte, 16)
		_, _ = rand.Read(exportedSessionKey)
		rc4k, err := rc4.NewCipher(sessionBaseKey)
		if err != nil {
			return nil, nil, err
		}
		encRandomKey = make([]byte, 16)
		rc4k.XORKeyStream(encRandomKey, exportedSessionKey)
	}

	clientSignKey := md5Sum(exportedSessionKey, "session key to client-to-server signing key magic constant\x00")
	serverSignKey := md5Sum(exportedSessionKey, "session key to server-to-client signing key magic constant\x00")
	clientSealKey := md5Sum(exportedSessionKey, "session key to client-to-server sealing key magic constant\x00")
	serverSealKey := md5Sum(exportedSessionKey, "session key to server-to-client sealing key magic constant\x00")

	cCipher, err := rc4.NewCipher(clientSealKey)
	if err != nil {
		return nil, nil, err
	}
	sCipher, err := rc4.NewCipher(serverSealKey)
	if err != nil {
		return nil, nil, err
	}

	negFlags := ntlmFlagUnicode | ntlmFlagRequestTgt | ntlmFlagSign | ntlmFlagSeal |
		ntlmFlagNTLM | ntlmFlagAlwaysSign | ntlmFlagExtSec | ntlmFlag128 | ntlmFlag56
	if hasKeyExch {
		negFlags |= ntlmFlagKeyExch
	}

	const hdrLen = 72
	off := hdrLen
	domOff := off
	off += len(domUTF16)
	userOff := off
	off += len(userUTF16)
	wsOff := off
	off += len(wsUTF16)
	lmOff := off
	off += len(lmResp)
	ntOff := off
	off += len(ntResp)
	keyOff := off
	off += len(encRandomKey)

	msg := make([]byte, off)
	copy(msg[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:12], 3)
	putSecBuf(msg[12:20], len(lmResp), lmOff)
	putSecBuf(msg[20:28], len(ntResp), ntOff)
	putSecBuf(msg[28:36], len(domUTF16), domOff)
	putSecBuf(msg[36:44], len(userUTF16), userOff)
	putSecBuf(msg[44:52], len(wsUTF16), wsOff)
	putSecBuf(msg[52:60], len(encRandomKey), keyOff)
	binary.LittleEndian.PutUint32(msg[60:64], negFlags)

	copy(msg[domOff:], domUTF16)
	copy(msg[userOff:], userUTF16)
	copy(msg[wsOff:], wsUTF16)
	copy(msg[lmOff:], lmResp)
	copy(msg[ntOff:], ntResp)
	copy(msg[keyOff:], encRandomKey)

	sess := &ntlmSession{
		keyExch:       hasKeyExch,
		clientSignKey: clientSignKey,
		serverSignKey: serverSignKey,
		clientSealRC4: cCipher,
		serverSealRC4: sCipher,
	}
	return msg, sess, nil
}

func wrapSPNEGOInit(ntlmType1 []byte) []byte {
	oidSPNEGO := []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	oidNTLMSSP := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	mechTypes := derTLV(0xa0, derTLV(0x30, oidNTLMSSP))
	mechToken := derTLV(0xa2, derTLV(0x04, ntlmType1))
	negInit := derTLV(0xa0, derTLV(0x30, append(mechTypes, mechToken...)))
	return derTLV(0x60, append(oidSPNEGO, negInit...))
}

func wrapSPNEGOResp(ntlmType3 []byte) []byte {
	respTok := derTLV(0xa2, derTLV(0x04, ntlmType3))
	return derTLV(0xa1, derTLV(0x30, respTok))
}

func derTLV(tag byte, content []byte) []byte {
	l := len(content)
	var lenBytes []byte
	switch {
	case l < 128:
		lenBytes = []byte{byte(l)}
	case l < 256:
		lenBytes = []byte{0x81, byte(l)}
	default:
		lenBytes = []byte{0x82, byte(l >> 8), byte(l)}
	}
	out := make([]byte, 0, 1+len(lenBytes)+l)
	out = append(out, tag)
	out = append(out, lenBytes...)
	out = append(out, content...)
	return out
}

func extractNTLMSSP(token []byte) []byte {
	idx := bytes.Index(token, []byte("NTLMSSP\x00"))
	if idx < 0 {
		return nil
	}
	return token[idx:]
}

func md5Sum(key []byte, label string) []byte {
	h := md5.New()
	_, _ = h.Write(key)
	_, _ = h.Write([]byte(label))
	return h.Sum(nil)
}

func putSecBuf(dst []byte, length, offset int) {
	binary.LittleEndian.PutUint16(dst[0:2], uint16(length))
	binary.LittleEndian.PutUint16(dst[2:4], uint16(length))
	binary.LittleEndian.PutUint32(dst[4:8], uint32(offset))
}

func splitWinUser(u string) (domain, user string) {
	if i := strings.Index(u, `\`); i >= 0 {
		return u[:i], u[i+1:]
	}
	if i := strings.Index(u, "@"); i >= 0 {
		return u[i+1:], u[:i]
	}
	return "", u
}

func ntowfv1(pass string) []byte {
	h := md4.New()
	_, _ = h.Write(toUTF16LE(pass))
	return h.Sum(nil)
}

func hmacMD5(key, data []byte) []byte {
	m := hmac.New(md5.New, key)
	_, _ = m.Write(data)
	return m.Sum(nil)
}

func toUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		b[i*2] = byte(v)
		b[i*2+1] = byte(v >> 8)
	}
	return b
}

func parseReceiveResponse(xmlStr string) (stdout, stderr []byte, done bool, exitCode int) {
	dec := xml.NewDecoder(strings.NewReader(xmlStr))
	var curStream string
	var inExitCode bool
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "Stream":
				curStream = ""
				for _, a := range t.Attr {
					if a.Name.Local == "Name" {
						curStream = a.Value
					}
				}
			case "CommandState":
				for _, a := range t.Attr {
					if a.Name.Local == "State" && strings.HasSuffix(a.Value, "/Done") {
						done = true
					}
				}
			case "ExitCode":
				inExitCode = true
			}
		case xml.CharData:
			if curStream != "" {
				decoded, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(t)))
				if decErr == nil {
					if curStream == "stderr" {
						stderr = append(stderr, decoded...)
					} else {
						stdout = append(stdout, decoded...)
					}
				}
			} else if inExitCode {
				if v, pErr := strconv.Atoi(strings.TrimSpace(string(t))); pErr == nil {
					exitCode = v
				}
			}
		case xml.EndElement:
			if t.Name.Local == "Stream" {
				curStream = ""
			} else if t.Name.Local == "ExitCode" {
				inExitCode = false
			}
		}
	}
	return stdout, stderr, done, exitCode
}

func extractTagValue(xmlStr, localName string) string {
	dec := xml.NewDecoder(strings.NewReader(xmlStr))
	match := false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == localName {
				match = true
			}
		case xml.CharData:
			if match {
				return strings.TrimSpace(string(t))
			}
		case xml.EndElement:
			if t.Name.Local == localName {
				match = false
			}
		}
	}
	return ""
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func truncateStr(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
