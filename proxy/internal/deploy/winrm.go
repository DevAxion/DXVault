package deploy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

// DeployOverWinRM pushes dxvault-agent.exe to a Windows target over WS-Man HTTP (5985) or HTTPS (5986)
// using Basic or NTLMv2 authentication and registers the silent DXVaultAgent Windows Service.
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
	agentPort := spec.AgentPort
	if agentPort <= 0 {
		agentPort = 8444
	}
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
	shellID, err := client.createShell(ctx)
	if err != nil {
		return AgentDeployResult{}, fmt.Errorf("WinRM %s: %w", endpoint, err)
	}
	defer func() {
		_ = client.deleteShell(context.Background(), shellID)
	}()

	installDir := `C:\Program Files\DXVault\agent`
	remoteExe := installDir + `\dxvault-agent.exe`

	if out, err := client.runPS(ctx, shellID, fmt.Sprintf("New-Item -ItemType Directory -Force -Path %s | Out-Null", psQuote(installDir))); err != nil {
		return AgentDeployResult{}, fmt.Errorf("create Windows agent dir over WinRM: %w (%s)", err, strings.TrimSpace(out))
	}

	if err := client.uploadFileChunked(ctx, shellID, spec.AgentBinPath, remoteExe); err != nil {
		return AgentDeployResult{}, fmt.Errorf("upload Windows agent over WinRM: %w", err)
	}

	ps := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
New-NetFirewallRule -DisplayName "DXVault In-Guest Agent (%d)" -Direction Inbound -Protocol TCP -LocalPort %d -Action Allow -ErrorAction SilentlyContinue | Out-Null
& %s install-service --listen "0.0.0.0:%d" --token %s --service-name %s
`, agentPort, agentPort, psQuote(remoteExe), agentPort, psQuote(spec.BearerToken), psQuote(svcName))

	out, err := client.runPS(ctx, shellID, ps)
	if err != nil {
		return AgentDeployResult{}, fmt.Errorf("install Windows Service over WinRM: %w (%s)", err, strings.TrimSpace(out))
	}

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

type winrmClient struct {
	endpoint string
	user     string
	password string
	http     *http.Client
	useBasic bool
}

func newWinRMClient(endpoint, user, password string) *winrmClient {
	return &winrmClient{
		endpoint: endpoint,
		user:     user,
		password: password,
		http: &http.Client{
			Timeout: 60 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // self-signed WinRM certs
			},
		},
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
	defer func() {
		_ = c.signalTerminate(context.Background(), shellID, cmdID)
	}()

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

func (c *winrmClient) uploadFileChunked(ctx context.Context, shellID, localPath, remotePath string) error {
	raw, err := os.ReadFile(localPath)
	if err != nil {
		return err
	}
	if _, err := c.runPS(ctx, shellID, fmt.Sprintf("[IO.File]::WriteAllBytes(%s, [byte[]]::new(0))", psQuote(remotePath))); err != nil {
		return err
	}

	// Keep each SOAP envelope well below WinRM's 150 KB MaxEnvelopeSize (~24 KB raw -> ~32 KB base64).
	const chunkSize = 24 * 1024
	for off := 0; off < len(raw); off += chunkSize {
		end := min(off+chunkSize, len(raw))
		b64 := base64.StdEncoding.EncodeToString(raw[off:end])
		ps := fmt.Sprintf(
			"$b=[Convert]::FromBase64String('%s');$fs=[IO.File]::Open(%s,[IO.FileMode]::Append);try{$fs.Write($b,0,$b.Length)}finally{$fs.Dispose()}",
			b64, psQuote(remotePath),
		)
		if out, err := c.runPS(ctx, shellID, ps); err != nil {
			return fmt.Errorf("chunk %d/%d: %w (%s)", off, len(raw), err, out)
		}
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
		return c.sendSingleSOAP(ctx, soapBody, "Basic "+base64.StdEncoding.EncodeToString([]byte(c.user+":"+c.password)))
	}

	// Step 1: Try NTLM Type 1 (or probe WWW-Authenticate methods).
	t1 := buildNTLMType1()
	status, hdr, body, err := c.rawPost(ctx, soapBody, "NTLM "+base64.StdEncoding.EncodeToString(t1))
	if err != nil {
		return "", err
	}
	if status == http.StatusOK {
		return body, nil
	}

	if status == http.StatusUnauthorized {
		authHdrs := hdr.Values("Www-Authenticate")
		for _, h := range authHdrs {
			for _, part := range strings.Split(h, ",") {
				p := strings.TrimSpace(part)
				if strings.HasPrefix(p, "NTLM ") && len(p) > 5 {
					chal, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(p[5:]))
					if decErr == nil && len(chal) >= 32 {
						t3 := buildNTLMType3(chal, c.user, c.password)
						return c.sendSingleSOAP(ctx, soapBody, "NTLM "+base64.StdEncoding.EncodeToString(t3))
					}
				}
			}
		}
		for _, h := range authHdrs {
			if strings.Contains(strings.ToLower(h), "basic") {
				c.useBasic = true
				return c.sendSingleSOAP(ctx, soapBody, "Basic "+base64.StdEncoding.EncodeToString([]byte(c.user+":"+c.password)))
			}
		}
		if strings.HasPrefix(c.endpoint, "http://") {
			return "", fmt.Errorf("WinRM 401 Unauthorized (%s). Windows HTTP WinRM (5985) adətən şifrəsiz SOAP-a icazə vermir: HTTPS 5986 istifadə edin, və ya Windows-da 'winrm set winrm/config/service @{AllowUnencrypted=\"true\"} ; winrm set winrm/config/service/auth @{Basic=\"true\"}' açın, yaxud OpenSSH (port 22) qurun", strings.Join(authHdrs, "; "))
		}
		return "", fmt.Errorf("WinRM 401 Unauthorized (istifadəçi adı/şifrə səhvdir və ya auth metodu dəstəklənmir: %s)", strings.Join(authHdrs, "; "))
	}

	return "", fmt.Errorf("WinRM HTTP %d: %s", status, truncateStr(body, 300))
}

func (c *winrmClient) sendSingleSOAP(ctx context.Context, soapBody, authHeader string) (string, error) {
	status, _, body, err := c.rawPost(ctx, soapBody, authHeader)
	if err != nil {
		return "", err
	}
	if status >= 200 && status < 300 {
		return body, nil
	}
	if status == http.StatusUnauthorized {
		return "", errors.New("WinRM 401 Unauthorized (login/şifrə səhvdir və ya Basic/NTLM bloklanıb)")
	}
	if fault := extractTagValue(body, "Text"); fault != "" {
		return "", fmt.Errorf("WinRM SOAP xətası (%d): %s", status, fault)
	}
	return "", fmt.Errorf("WinRM HTTP %d: %s", status, truncateStr(body, 300))
}

func (c *winrmClient) rawPost(ctx context.Context, soapBody, authHeader string) (int, http.Header, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, strings.NewReader(soapBody))
	if err != nil {
		return 0, nil, "", err
	}
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	return resp.StatusCode, resp.Header, string(raw), err
}

func buildNTLMType1() []byte {
	// NTLMSSP Negotiate (Unicode | OEM | RequestTarget | NTLM | AlwaysSign | ExtendedSessionSecurity)
	b := make([]byte, 32)
	copy(b[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:12], 1)
	binary.LittleEndian.PutUint32(b[12:16], 0x00088207)
	return b
}

func buildNTLMType3(type2 []byte, rawUser, password string) []byte {
	var challenge [8]byte
	copy(challenge[:], type2[24:32])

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
	// Windows FILETIME: 100ns intervals since Jan 1, 1601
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

	msg := make([]byte, off)
	copy(msg[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:12], 3)
	putSecBuf(msg[12:20], len(lmResp), lmOff)
	putSecBuf(msg[20:28], len(ntResp), ntOff)
	putSecBuf(msg[28:36], len(domUTF16), domOff)
	putSecBuf(msg[36:44], len(userUTF16), userOff)
	putSecBuf(msg[44:52], len(wsUTF16), wsOff)
	putSecBuf(msg[52:60], 0, off)
	binary.LittleEndian.PutUint32(msg[60:64], 0x00088205)

	copy(msg[domOff:], domUTF16)
	copy(msg[userOff:], userUTF16)
	copy(msg[wsOff:], wsUTF16)
	copy(msg[lmOff:], lmResp)
	copy(msg[ntOff:], ntResp)
	return msg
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
				_, _ = fmt.Sscanf(strings.TrimSpace(string(t)), "%d", &exitCode)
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
