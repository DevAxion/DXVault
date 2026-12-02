package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"
)

const oneDriveChunkSize = 10 * 1024 * 1024 // 10 MiB per Microsoft Graph upload session slice

type oneDriveBackend struct {
	clientID     string
	clientSecret string
	refreshToken string
	tenantID     string
	rootFolder   string
	httpClient   *http.Client

	mu          sync.Mutex
	accessToken string
	expiresAt   time.Time
}

func newOneDriveBackend(cfg Config) (*oneDriveBackend, error) {
	if strings.TrimSpace(cfg.ClientID) == "" || strings.TrimSpace(cfg.ClientSecret) == "" || strings.TrimSpace(cfg.RefreshToken) == "" {
		return nil, errors.New("OneDrive client_id, client_secret and refresh_token are required")
	}
	tenant := strings.TrimSpace(cfg.TenantID)
	if tenant == "" {
		tenant = "common"
	}
	folder := strings.Trim(strings.ReplaceAll(cfg.FolderID, "\\", "/"), "/")
	if folder == "" {
		folder = "DXVaultRepo"
	}
	return &oneDriveBackend{
		clientID:     cfg.ClientID,
		clientSecret: cfg.ClientSecret,
		refreshToken: cfg.RefreshToken,
		tenantID:     tenant,
		rootFolder:   folder,
		httpClient:   &http.Client{Timeout: 30 * time.Minute},
	}, nil
}

func (o *oneDriveBackend) token(ctx context.Context) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.accessToken != "" && time.Now().Add(60*time.Second).Before(o.expiresAt) {
		return o.accessToken, nil
	}

	form := url.Values{
		"client_id":     {o.clientID},
		"client_secret": {o.clientSecret},
		"refresh_token": {o.refreshToken},
		"grant_type":    {"refresh_token"},
		"scope":         {"Files.ReadWrite offline_access"},
	}
	tokURL := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", url.PathEscape(o.tenantID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := o.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("OneDrive OAuth2 HTTP %s: %s", resp.Status, string(raw))
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &tok); err != nil {
		return "", err
	}
	o.accessToken = tok.AccessToken
	o.expiresAt = time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second)
	return o.accessToken, nil
}

func (o *oneDriveBackend) List(ctx context.Context) (map[string]RemoteFile, error) {
	out := make(map[string]RemoteFile)
	if err := o.walk(ctx, "", out); err != nil {
		return nil, err
	}
	return out, nil
}

func (o *oneDriveBackend) walk(ctx context.Context, relDir string, out map[string]RemoteFile) error {
	tok, err := o.token(ctx)
	if err != nil {
		return err
	}
	remotePath := strings.Trim(path.Join(o.rootFolder, relDir), "/")
	nextURL := fmt.Sprintf("https://graph.microsoft.com/v1.0/me/drive/root:/%s:/children?$top=999", encodeS3Path(remotePath))

	for nextURL != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, nextURL, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)

		resp, err := o.httpClient.Do(req)
		if err != nil {
			return err
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil
		}
		if resp.StatusCode >= 300 {
			return fmt.Errorf("OneDrive list HTTP %s: %s", resp.Status, string(raw))
		}

		var page struct {
			NextLink string `json:"@odata.nextLink"`
			Value    []struct {
				Name   string    `json:"name"`
				Size   int64     `json:"size"`
				Folder *struct{} `json:"folder"`
			} `json:"value"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, item := range page.Value {
			rel := strings.Trim(path.Join(relDir, item.Name), "/")
			if item.Folder != nil {
				if err := o.walk(ctx, rel, out); err != nil {
					return err
				}
			} else {
				out[rel] = RemoteFile{RelPath: rel, Size: item.Size}
			}
		}
		nextURL = page.NextLink
	}
	return nil
}

func (o *oneDriveBackend) Put(ctx context.Context, relPath, localPath string, size int64) error {
	tok, err := o.token(ctx)
	if err != nil {
		return err
	}
	remotePath := strings.Trim(path.Join(o.rootFolder, relPath), "/")

	if size <= 4*1024*1024 {
		data, err := os.ReadFile(localPath)
		if err != nil {
			return err
		}
		u := fmt.Sprintf("https://graph.microsoft.com/v1.0/me/drive/root:/%s:/content", encodeS3Path(remotePath))
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(data))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := o.httpClient.Do(req)
		if err != nil {
			return err
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("OneDrive simple PUT HTTP %s: %s", resp.Status, string(raw))
		}
		return nil
	}

	// Large files (>4 MiB, e.g. 64 MiB .dxp packs) require Graph createUploadSession.
	sessURL := fmt.Sprintf("https://graph.microsoft.com/v1.0/me/drive/root:/%s:/createUploadSession", encodeS3Path(remotePath))
	sessReqBody, _ := json.Marshal(map[string]any{
		"item": map[string]any{
			"@microsoft.graph.conflictBehavior": "replace",
		},
	})
	sessReq, err := http.NewRequestWithContext(ctx, http.MethodPost, sessURL, bytes.NewReader(sessReqBody))
	if err != nil {
		return err
	}
	sessReq.Header.Set("Authorization", "Bearer "+tok)
	sessReq.Header.Set("Content-Type", "application/json")
	sessResp, err := o.httpClient.Do(sessReq)
	if err != nil {
		return err
	}
	rawSess, _ := io.ReadAll(sessResp.Body)
	_ = sessResp.Body.Close()
	if sessResp.StatusCode >= 300 {
		return fmt.Errorf("OneDrive createUploadSession HTTP %s: %s", sessResp.Status, string(rawSess))
	}
	var sess struct {
		UploadURL string `json:"uploadUrl"`
	}
	if err := json.Unmarshal(rawSess, &sess); err != nil || sess.UploadURL == "" {
		return errors.New("OneDrive createUploadSession did not return uploadUrl")
	}

	f, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer f.Close()

	buf := make([]byte, oneDriveChunkSize)
	var offset int64
	for offset < size {
		toRead := min(int64(len(buf)), size-offset)
		n, err := io.ReadFull(f, buf[:toRead])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		chunkReq, err := http.NewRequestWithContext(ctx, http.MethodPut, sess.UploadURL, bytes.NewReader(buf[:n]))
		if err != nil {
			return err
		}
		chunkReq.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, offset+int64(n)-1, size))
		chunkResp, err := o.httpClient.Do(chunkReq)
		if err != nil {
			return err
		}
		cRaw, _ := io.ReadAll(chunkResp.Body)
		_ = chunkResp.Body.Close()
		if chunkResp.StatusCode >= 300 {
			return fmt.Errorf("OneDrive chunk PUT HTTP %s: %s", chunkResp.Status, string(cRaw))
		}
		offset += int64(n)
	}
	return nil
}

func (o *oneDriveBackend) Get(ctx context.Context, relPath, localPath string) error {
	tok, err := o.token(ctx)
	if err != nil {
		return err
	}
	remotePath := strings.Trim(path.Join(o.rootFolder, relPath), "/")
	u := fmt.Sprintf("https://graph.microsoft.com/v1.0/me/drive/root:/%s:/content", encodeS3Path(remotePath))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)

	resp, err := o.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("OneDrive download HTTP %s: %s", resp.Status, string(raw))
	}
	out, err := os.OpenFile(localPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, resp.Body); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
