package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

type gdriveBackend struct {
	clientID     string
	clientSecret string
	refreshToken string
	rootFolderID string
	httpClient   *http.Client

	mu          sync.Mutex
	accessToken string
	expiresAt   time.Time
	folderCache map[string]string // relDir -> Drive folder ID
	fileIDCache map[string]string // relPath -> Drive file ID
}

func newGDriveBackend(cfg Config) (*gdriveBackend, error) {
	if strings.TrimSpace(cfg.ClientID) == "" || strings.TrimSpace(cfg.ClientSecret) == "" || strings.TrimSpace(cfg.RefreshToken) == "" {
		return nil, errors.New("Google Drive client_id, client_secret and refresh_token are required")
	}
	root := strings.TrimSpace(cfg.FolderID)
	if root == "" {
		root = "root"
	}
	return &gdriveBackend{
		clientID:     cfg.ClientID,
		clientSecret: cfg.ClientSecret,
		refreshToken: cfg.RefreshToken,
		rootFolderID: root,
		httpClient:   &http.Client{Timeout: 30 * time.Minute},
		folderCache:  map[string]string{"": root},
		fileIDCache:  make(map[string]string),
	}, nil
}

func (g *gdriveBackend) token(ctx context.Context) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.accessToken != "" && time.Now().Add(60*time.Second).Before(g.expiresAt) {
		return g.accessToken, nil
	}

	form := url.Values{
		"client_id":     {g.clientID},
		"client_secret": {g.clientSecret},
		"refresh_token": {g.refreshToken},
		"grant_type":    {"refresh_token"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://oauth2.googleapis.com/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("Google OAuth2 HTTP %s: %s", resp.Status, string(raw))
	}

	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &tok); err != nil {
		return "", err
	}
	g.accessToken = tok.AccessToken
	g.expiresAt = time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second)
	return g.accessToken, nil
}

func (g *gdriveBackend) List(ctx context.Context) (map[string]RemoteFile, error) {
	out := make(map[string]RemoteFile)
	if err := g.walkFolder(ctx, g.rootFolderID, "", out); err != nil {
		return nil, err
	}
	return out, nil
}

func (g *gdriveBackend) walkFolder(ctx context.Context, folderID, prefix string, out map[string]RemoteFile) error {
	tok, err := g.token(ctx)
	if err != nil {
		return err
	}
	pageToken := ""
	for {
		q := url.Values{}
		q.Set("q", fmt.Sprintf("'%s' in parents and trashed = false", strings.ReplaceAll(folderID, "'", "\\'")))
		q.Set("fields", "nextPageToken, files(id, name, mimeType, size)")
		q.Set("pageSize", "1000")
		if pageToken != "" {
			q.Set("pageToken", pageToken)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.googleapis.com/drive/v3/files?"+q.Encode(), nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)

		resp, err := g.httpClient.Do(req)
		if err != nil {
			return err
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("Google Drive list HTTP %s: %s", resp.Status, string(raw))
		}

		var page struct {
			NextPageToken string `json:"nextPageToken"`
			Files         []struct {
				ID       string `json:"id"`
				Name     string `json:"name"`
				MimeType string `json:"mimeType"`
				Size     string `json:"size"`
			} `json:"files"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}

		for _, f := range page.Files {
			rel := path.Join(prefix, f.Name)
			if f.MimeType == "application/vnd.google-apps.folder" {
				g.folderCache[rel] = f.ID
				if err := g.walkFolder(ctx, f.ID, rel, out); err != nil {
					return err
				}
			} else {
				sz, _ := strconv.ParseInt(f.Size, 10, 64)
				g.fileIDCache[rel] = f.ID
				out[rel] = RemoteFile{RelPath: rel, Size: sz}
			}
		}

		if page.NextPageToken == "" {
			break
		}
		pageToken = page.NextPageToken
	}
	return nil
}

func (g *gdriveBackend) ensureFolder(ctx context.Context, relDir string) (string, error) {
	relDir = strings.Trim(relDir, "/")
	if relDir == "" || relDir == "." {
		return g.rootFolderID, nil
	}
	if id, ok := g.folderCache[relDir]; ok {
		return id, nil
	}

	parentDir := path.Dir(relDir)
	if parentDir == "." {
		parentDir = ""
	}
	parentID, err := g.ensureFolder(ctx, parentDir)
	if err != nil {
		return "", err
	}

	tok, err := g.token(ctx)
	if err != nil {
		return "", err
	}
	meta, _ := json.Marshal(map[string]any{
		"name":     path.Base(relDir),
		"mimeType": "application/vnd.google-apps.folder",
		"parents":  []string{parentID},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://www.googleapis.com/drive/v3/files", bytes.NewReader(meta))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("create Google Drive folder %s HTTP %s: %s", relDir, resp.Status, string(raw))
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		return "", err
	}
	g.folderCache[relDir] = created.ID
	return created.ID, nil
}

func (g *gdriveBackend) Put(ctx context.Context, relPath, localPath string, _ int64) error {
	parentID, err := g.ensureFolder(ctx, path.Dir(relPath))
	if err != nil {
		return err
	}
	tok, err := g.token(ctx)
	if err != nil {
		return err
	}

	f, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer f.Close()

	var bodyBuf bytes.Buffer
	mw := multipart.NewWriter(&bodyBuf)

	metaHeader := textproto.MIMEHeader{}
	metaHeader.Set("Content-Type", "application/json; charset=UTF-8")
	metaPart, err := mw.CreatePart(metaHeader)
	if err != nil {
		return err
	}
	existingID, exists := g.fileIDCache[relPath]
	metaObj := map[string]any{"name": path.Base(relPath)}
	if !exists {
		metaObj["parents"] = []string{parentID}
	}
	_ = json.NewEncoder(metaPart).Encode(metaObj)

	dataHeader := textproto.MIMEHeader{}
	dataHeader.Set("Content-Type", "application/octet-stream")
	dataPart, err := mw.CreatePart(dataHeader)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dataPart, f); err != nil {
		return err
	}
	_ = mw.Close()

	method := http.MethodPost
	endpoint := "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart"
	if exists {
		method = http.MethodPatch
		endpoint = fmt.Sprintf("https://www.googleapis.com/upload/drive/v3/files/%s?uploadType=multipart", existingID)
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, &bodyBuf)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "multipart/related; boundary="+mw.Boundary())

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return err
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("Google Drive upload HTTP %s: %s", resp.Status, string(raw))
	}
	var res struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &res) == nil && res.ID != "" {
		g.fileIDCache[relPath] = res.ID
	}
	return nil
}

func (g *gdriveBackend) Get(ctx context.Context, relPath, localPath string) error {
	id, ok := g.fileIDCache[relPath]
	if !ok {
		return fmt.Errorf("Google Drive file %q not found", relPath)
	}
	tok, err := g.token(ctx)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("https://www.googleapis.com/drive/v3/files/%s?alt=media", id), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("Google Drive download HTTP %s: %s", resp.Status, string(raw))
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
