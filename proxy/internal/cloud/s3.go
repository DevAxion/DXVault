package cloud

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

type s3Backend struct {
	endpoint       *url.URL
	region         string
	bucket         string
	prefix         string
	accessKey      string
	secretKey      string
	forcePathStyle bool
	objectLockMode string
	objectLockDays int
	httpClient     *http.Client
}

func newS3Backend(cfg Config) (*s3Backend, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" || strings.TrimSpace(cfg.Bucket) == "" ||
		strings.TrimSpace(cfg.AccessKey) == "" || strings.TrimSpace(cfg.SecretKey) == "" {
		return nil, errors.New("S3 endpoint, bucket, access_key and secret_key are required")
	}
	ep := strings.TrimSpace(cfg.Endpoint)
	if !strings.Contains(ep, "://") {
		ep = "https://" + ep
	}
	u, err := url.Parse(strings.TrimRight(ep, "/"))
	if err != nil {
		return nil, fmt.Errorf("parse s3 endpoint: %w", err)
	}
	reg := strings.TrimSpace(cfg.Region)
	if reg == "" {
		reg = "us-east-1"
	}
	prefix := strings.Trim(strings.ReplaceAll(cfg.Prefix, "\\", "/"), "/")
	if prefix != "" {
		prefix += "/"
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Minute}
	}
	lockMode := strings.ToUpper(strings.TrimSpace(cfg.ObjectLockMode))
	if lockMode != "GOVERNANCE" && lockMode != "COMPLIANCE" {
		lockMode = ""
	}
	return &s3Backend{
		endpoint:       u,
		region:         reg,
		bucket:         strings.TrimSpace(cfg.Bucket),
		prefix:         prefix,
		accessKey:      cfg.AccessKey,
		secretKey:      cfg.SecretKey,
		forcePathStyle: cfg.ForcePathStyle || strings.Contains(u.Host, ":") || strings.HasPrefix(u.Hostname(), "10.") || strings.HasPrefix(u.Hostname(), "192.168.") || u.Hostname() == "localhost",
		objectLockMode: lockMode,
		objectLockDays: cfg.ObjectLockDays,
		httpClient:     hc,
	}, nil
}

func (s *s3Backend) List(ctx context.Context) (map[string]RemoteFile, error) {
	out := make(map[string]RemoteFile)
	token := ""

	for {
		q := url.Values{}
		q.Set("list-type", "2")
		if s.prefix != "" {
			q.Set("prefix", s.prefix)
		}
		if token != "" {
			q.Set("continuation-token", token)
		}

		req, err := s.newSignedRequest(ctx, http.MethodGet, "", q, nil, 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", nil)
		if err != nil {
			return nil, err
		}
		resp, err := s.httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode >= 300 {
			return nil, fmt.Errorf("S3 ListObjectsV2 HTTP %s: %s", resp.Status, string(body))
		}

		var parsed struct {
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
			Contents              []struct {
				Key  string `xml:"Key"`
				Size int64  `xml:"Size"`
			} `xml:"Contents"`
		}
		if err := xml.Unmarshal(body, &parsed); err != nil {
			return nil, err
		}
		for _, c := range parsed.Contents {
			rel := strings.TrimPrefix(c.Key, s.prefix)
			if rel != "" {
				out[rel] = RemoteFile{RelPath: rel, Size: c.Size}
			}
		}
		if !parsed.IsTruncated || parsed.NextContinuationToken == "" {
			break
		}
		token = parsed.NextContinuationToken
	}
	return out, nil
}

func (s *s3Backend) Put(ctx context.Context, relPath, localPath string, size int64) error {
	f, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer f.Close()

	h := sha256.New()
	m := md5.New() //nolint:gosec
	if _, err := io.Copy(io.MultiWriter(h, m), f); err != nil {
		return err
	}
	payloadHash := hex.EncodeToString(h.Sum(nil))
	contentMD5 := base64.StdEncoding.EncodeToString(m.Sum(nil))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}

	var extra map[string]string
	if s.objectLockMode != "" && s.objectLockDays > 0 {
		retainUntil := time.Now().UTC().Add(time.Duration(s.objectLockDays) * 24 * time.Hour).Format(time.RFC3339)
		extra = map[string]string{
			"content-md5":                      contentMD5,
			"x-amz-object-lock-mode":           s.objectLockMode,
			"x-amz-object-lock-retain-until-date": retainUntil,
		}
	}

	req, err := s.newSignedRequest(ctx, http.MethodPut, s.prefix+relPath, nil, f, size, payloadHash, extra)
	if err != nil {
		return err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("S3 PutObject HTTP %s: %s", resp.Status, string(body))
	}
	return nil
}

func (s *s3Backend) Get(ctx context.Context, relPath, localPath string) error {
	req, err := s.newSignedRequest(ctx, http.MethodGet, s.prefix+relPath, nil, nil, 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", nil)
	if err != nil {
		return err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("S3 GetObject HTTP %s: %s", resp.Status, string(body))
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

func (s *s3Backend) newSignedRequest(
	ctx context.Context,
	method string,
	key string,
	query url.Values,
	body io.Reader,
	contentLen int64,
	payloadHash string,
	extraHeaders map[string]string,
) (*http.Request, error) {
	u := *s.endpoint
	cleanKey := strings.TrimPrefix(key, "/")
	if s.forcePathStyle {
		if cleanKey == "" {
			u.Path = "/" + s.bucket
		} else {
			u.Path = "/" + s.bucket + "/" + cleanKey
		}
	} else {
		u.Host = s.bucket + "." + u.Host
		u.Path = "/" + cleanKey
	}
	if query != nil {
		u.RawQuery = query.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	if contentLen > 0 {
		req.ContentLength = contentLen
	}

	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	hdrs := map[string]string{
		"host":                 u.Host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	for k, v := range extraHeaders {
		if strings.TrimSpace(v) != "" {
			hdrs[strings.ToLower(k)] = strings.TrimSpace(v)
		}
	}
	for k, v := range hdrs {
		if k == "content-md5" {
			req.Header.Set("Content-MD5", v)
		} else if k == "host" {
			req.Header.Set("Host", v)
		} else {
			req.Header.Set(k, v)
		}
	}

	headerKeys := make([]string, 0, len(hdrs))
	for k := range hdrs {
		headerKeys = append(headerKeys, k)
	}
	sort.Strings(headerKeys)

	var canonBuf strings.Builder
	for _, k := range headerKeys {
		canonBuf.WriteString(k)
		canonBuf.WriteByte(':')
		canonBuf.WriteString(hdrs[k])
		canonBuf.WriteByte('\n')
	}

	canonicalURI := encodeS3Path(u.Path)
	canonicalQuery := encodeCanonicalQuery(query)
	canonicalHeaders := canonBuf.String()
	signedHeaders := strings.Join(headerKeys, ";")

	canonicalReq := strings.Join([]string{method, canonicalURI, canonicalQuery, canonicalHeaders, signedHeaders, payloadHash}, "\n")
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, s.region)
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, scope, sha256Hex([]byte(canonicalReq)))

	kDate := hmacSHA256([]byte("AWS4"+s.secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(s.region))
	kService := hmacSHA256(kRegion, []byte("s3"))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	sig := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))

	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.accessKey, scope, signedHeaders, sig))
	return req, nil
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func encodeS3Path(p string) string {
	if p == "" {
		return "/"
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = strings.ReplaceAll(url.PathEscape(s), "+", "%20")
	}
	return strings.Join(segs, "/")
}

func encodeCanonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v))
		}
	}
	return strings.Join(parts, "&")
}
