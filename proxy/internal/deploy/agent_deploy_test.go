package deploy

import (
	"bytes"
	"context"
	"crypto/rc4"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type mockDeployRunner struct {
	mu       sync.Mutex
	cmds     []string
	uploads  map[string]string
}

func (m *mockDeployRunner) Run(_ context.Context, cmd string) (string, error) {
	m.mu.Lock()
	m.cmds = append(m.cmds, cmd)
	m.mu.Unlock()
	return "active\n", nil
}

func (m *mockDeployRunner) UploadFile(_ context.Context, localPath, remotePath string, _ bool) error {
	m.mu.Lock()
	m.uploads[remotePath] = localPath
	m.mu.Unlock()
	return nil
}

func (m *mockDeployRunner) Close() error { return nil }

func TestDeployOverSSH_LinuxSystemdAndWindowsService(t *testing.T) {
	dir := t.TempDir()
	linBin := filepath.Join(dir, "dxvault-agent-linux")
	winBin := filepath.Join(dir, "dxvault-agent.exe")
	_ = os.WriteFile(linBin, []byte("ELF"), 0o755)
	_ = os.WriteFile(winBin, []byte("MZ"), 0o755)

	// 1. Linux non-root sudo systemd + TLS deployment
	mrLin := &mockDeployRunner{uploads: map[string]string{}}
	resLin, err := DeployOverSSH(context.Background(), AgentDeploySpec{
		TargetOS:     "linux",
		Host:         "10.20.30.40",
		SSHPort:      22,
		Username:     "ubuntu",
		Password:     "sudopw",
		AgentBinPath: linBin,
		AgentPort:    8444,
		BearerToken:  "tok-linux",
		UseTLS:       true,
	}, mrLin)
	if err != nil {
		t.Fatalf("DeployOverSSH linux failed: %v", err)
	}
	if resLin.AgentURL != "https://10.20.30.40:8444" || resLin.ServiceName != "dxvault-agent" {
		t.Fatalf("unexpected linux result: %+v", resLin)
	}
	if len(mrLin.cmds) == 0 || !strings.Contains(mrLin.cmds[0], "sudo -S") || !strings.Contains(mrLin.cmds[0], "systemctl restart dxvault-agent.service") {
		t.Fatalf("expected sudo systemd unit script, got: %v", mrLin.cmds)
	}

	// 2. Windows native service SSH deployment
	mrWin := &mockDeployRunner{uploads: map[string]string{}}
	resWin, err := DeployOverSSH(context.Background(), AgentDeploySpec{
		TargetOS:     "windows",
		Host:         "10.20.30.50",
		SSHPort:      22,
		Username:     "Administrator",
		Password:     "winpw",
		AgentBinPath: winBin,
		AgentPort:    8444,
		BearerToken:  "tok-win",
	}, mrWin)
	if err != nil {
		t.Fatalf("DeployOverSSH windows failed: %v", err)
	}
	if resWin.AgentURL != "http://10.20.30.50:8444" || resWin.ServiceName != "DXVaultAgent" {
		t.Fatalf("unexpected windows result: %+v", resWin)
	}
	if mrWin.uploads[`C:\Program Files\DXVault\agent\dxvault-agent.exe`] != winBin {
		t.Fatalf("expected Windows agent binary upload, got: %+v", mrWin.uploads)
	}
}

func TestDeployOverWinRM_NTLMChallengeAndDeploy(t *testing.T) {
	dir := t.TempDir()
	winBin := filepath.Join(dir, "dxvault-agent.exe")
	_ = os.WriteFile(winBin, []byte("MZ-WIN-BINARY"), 0o755)

	srvChallenge := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	type2 := make([]byte, 48)
	copy(type2[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(type2[8:12], 2)
	binary.LittleEndian.PutUint32(type2[20:24], ntlmFlagUnicode|ntlmFlagNTLM|ntlmFlagExtSec|ntlmFlagSign|ntlmFlagSeal|ntlmFlagKeyExch|ntlmFlag128)
	copy(type2[24:32], srvChallenge)
	chalHdr := "Negotiate " + base64.StdEncoding.EncodeToString(wrapSPNEGOResp(type2))

	var mu sync.Mutex
	var srvSide *ntlmSession
	var srvSeq uint32
	var seenType3, seenCreate, seenCmd, seenSend, seenDelete bool
	var stdinCaptured bytes.Buffer

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(auth, "Negotiate ") {
			wire, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Negotiate "))
			tok := extractNTLMSSP(wire)
			if len(tok) >= 12 && binary.LittleEndian.Uint32(tok[8:12]) == 1 {
				w.Header().Set("WWW-Authenticate", chalHdr)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if len(tok) >= 64 && binary.LittleEndian.Uint32(tok[8:12]) == 3 {
				seenType3 = true
				ntLen := int(binary.LittleEndian.Uint16(tok[20:22]))
				ntOff := int(binary.LittleEndian.Uint32(tok[24:28]))
				keyLen := int(binary.LittleEndian.Uint16(tok[52:54]))
				keyOff := int(binary.LittleEndian.Uint32(tok[56:60]))
				ntProof := tok[ntOff : ntOff+16]
				_ = ntLen
				encKey := tok[keyOff : keyOff+keyLen]

				ntHash := ntowfv1("Secret123!")
				ntv2Hash := hmacMD5(ntHash, toUTF16LE("ADMINISTRATORMILLA"))
				sessBase := hmacMD5(ntv2Hash, ntProof)
				rk, _ := rc4.NewCipher(sessBase)
				expKey := make([]byte, len(encKey))
				rk.XORKeyStream(expKey, encKey)

				cSign := md5Sum(expKey, "session key to client-to-server signing key magic constant\x00")
				sSign := md5Sum(expKey, "session key to server-to-client signing key magic constant\x00")
				cSeal, _ := rc4.NewCipher(md5Sum(expKey, "session key to client-to-server sealing key magic constant\x00"))
				sSeal, _ := rc4.NewCipher(md5Sum(expKey, "session key to server-to-client sealing key magic constant\x00"))

				mu.Lock()
				srvSide = &ntlmSession{
					keyExch:       true,
					clientSignKey: cSign,
					serverSignKey: sSign,
					clientSealRC4: cSeal,
					serverSealRC4: sSeal,
				}
				srvSeq = 0
				mu.Unlock()
			}
		} else {
			mu.Lock()
			hasSess := srvSide != nil
			mu.Unlock()
			if !hasSess {
				w.Header().Set("WWW-Authenticate", "Negotiate, Kerberos")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}

		rawBytes, _ := io.ReadAll(r.Body)
		ct := r.Header.Get("Content-Type")
		mu.Lock()
		ss := srvSide
		mu.Unlock()

		var body string
		if strings.Contains(ct, "multipart/encrypted") {
			// Server unseals client payload using clientSealRC4 + clientSignKey.
			plain, err := unwrapAndUnsealWinRM(ct, rawBytes, &ntlmSession{
				keyExch:       true,
				serverSignKey: ss.clientSignKey,
				serverSealRC4: ss.clientSealRC4,
			})
			if err != nil {
				t.Fatalf("server unseal failed: %v", err)
			}
			body = string(plain)
		} else {
			body = string(rawBytes)
		}

		var respXML string
		switch {
		case strings.Contains(body, "transfer/Create"):
			seenCreate = true
			respXML = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><rsp:Shell xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><rsp:ShellId>shell-123</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`
		case strings.Contains(body, "windows/shell/Command"):
			seenCmd = true
			respXML = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><rsp:CommandResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><rsp:CommandId>cmd-456</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`
		case strings.Contains(body, "windows/shell/Send"):
			seenSend = true
			chunkB64 := extractTagValue(body, "Stream")
			if decoded, err := base64.StdEncoding.DecodeString(chunkB64); err == nil {
				stdinCaptured.Write(decoded)
			}
			respXML = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><rsp:SendResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"/></s:Body></s:Envelope>`
		case strings.Contains(body, "windows/shell/Receive"):
			outB64 := base64.StdEncoding.EncodeToString([]byte("SERVICE_RUNNING\n"))
			respXML = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><rsp:ReceiveResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><rsp:Stream Name="stdout" CommandId="cmd-456">` + outB64 + `</rsp:Stream><rsp:CommandState CommandId="cmd-456" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`
		case strings.Contains(body, "transfer/Delete"):
			seenDelete = true
			respXML = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body/></s:Envelope>`
		default:
			respXML = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body/></s:Envelope>`
		}

		// Server seals response using serverSealRC4 + serverSignKey (and Windows-style leading tab / no blank line).
		mu.Lock()
		plainResp := []byte(respXML)
		sealedResp := make([]byte, len(plainResp))
		ss.serverSealRC4.XORKeyStream(sealedResp, plainResp)
		macIn := make([]byte, 4+len(plainResp))
		binary.LittleEndian.PutUint32(macIn[0:4], srvSeq)
		copy(macIn[4:], plainResp)
		dig := hmacMD5(ss.serverSignKey, macIn)[:8]
		ss.serverSealRC4.XORKeyStream(dig, dig)
		sig := make([]byte, 16)
		binary.LittleEndian.PutUint32(sig[0:4], 1)
		copy(sig[4:12], dig)
		binary.LittleEndian.PutUint32(sig[12:16], srvSeq)
		srvSeq++
		mu.Unlock()

		var out bytes.Buffer
		fmt.Fprintf(&out, "--%s\r\n", winrmMultipartBound)
		out.WriteString("\tContent-Type: application/HTTP-SPNEGO-session-encrypted\r\n")
		fmt.Fprintf(&out, "\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length=%d\r\n", len(plainResp))
		fmt.Fprintf(&out, "--%s\r\n", winrmMultipartBound)
		out.WriteString("\tContent-Type: application/octet-stream\r\n")
		var lenBuf [4]byte
		binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(sig)))
		out.Write(lenBuf[:])
		out.Write(sig)
		out.Write(sealedResp)
		fmt.Fprintf(&out, "--%s--\r\n", winrmMultipartBound)

		w.Header().Set("Content-Type", fmt.Sprintf(`multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="%s"`, winrmMultipartBound))
		_, _ = w.Write(out.Bytes())
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	res, err := DeployOverWinRM(context.Background(), AgentDeploySpec{
		TargetOS:     "windows",
		Host:         u.Hostname(),
		SSHPort:      port,
		Username:     `MILLA\Administrator`,
		Password:     "Secret123!",
		AgentBinPath: winBin,
		AgentPort:    8444,
		BearerToken:  "tok-winrm",
	})
	if err != nil {
		t.Fatalf("DeployOverWinRM failed: %v", err)
	}
	if !seenType3 || !seenCreate || !seenCmd || !seenSend || !seenDelete {
		t.Fatalf("expected NTLM Type3 + Create + Cmd + Send + Delete, got t3=%v create=%v cmd=%v send=%v del=%v", seenType3, seenCreate, seenCmd, seenSend, seenDelete)
	}
	wantLine := base64.StdEncoding.EncodeToString([]byte("MZ-WIN-BINARY")) + "\nDXV_EOF\n"
	if stdinCaptured.String() != wantLine {
		t.Fatalf("unexpected uploaded stdin content: %q want %q", stdinCaptured.String(), wantLine)
	}
	if res.Transport != "winrm" || res.ServiceName != "DXVaultAgent" {
		t.Fatalf("unexpected winrm result: %+v", res)
	}
}
