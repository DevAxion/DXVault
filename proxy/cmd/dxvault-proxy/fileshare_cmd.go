package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/agent"
	"github.com/devaxion/dxvault/proxy/internal/repo"
)

// ---------- shared helpers ----------

type agentConn struct {
	client  *http.Client
	baseURL string
	token   string
}

func agentFlags(fs *flag.FlagSet) (*string, *string, *bool) {
	u := fs.String("agent-url", os.Getenv("DXVAULT_AGENT_URL"), "agent base URL")
	t := fs.String("agent-token", os.Getenv("DXVAULT_AGENT_TOKEN"), "agent bearer token")
	i := fs.Bool("insecure", envBool("DXVAULT_INSECURE"), "skip agent TLS verification")
	localRootFlag = fs.String("local-root", os.Getenv("DXVAULT_LOCAL_ROOT"), "agentless: serve the share from this mounted SMB/NFS folder instead of an agent")
	return u, t, i
}

func newAgentConn(u, t string, insecure bool) (*agentConn, error) {
	if localRootFlag != nil && strings.TrimSpace(*localRootFlag) != "" {
		return startLocalShareAgent(*localRootFlag)
	}
	u = strings.TrimRight(strings.TrimSpace(u), "/")
	t = strings.TrimSpace(t)
	if u == "" || t == "" {
		return nil, errors.New("--agent-url and --agent-token are required")
	}
	return &agentConn{client: newAgentHTTPClient(insecure), baseURL: u, token: t}, nil
}

func (a *agentConn) do(ctx context.Context, method, p string, body io.Reader, contentType string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, a.baseURL+p, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		msg := readHTTPError(resp)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("agent %s tapılmadı — agent köhnədir, 'Push-Deploy' ilə yeniləyin", p)
		}
		return nil, fmt.Errorf("agent %s: %s", p, msg)
	}
	return resp, nil
}

func (a *agentConn) postJSON(ctx context.Context, p string, in, out any) error {
	b, _ := json.Marshal(in)
	resp, err := a.do(ctx, http.MethodPost, p, bytes.NewReader(b), "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// selectionArg returns the selected catalog paths: DXVAULT_PATHS_JSON (a JSON string array, safe for
// names containing commas) wins over the comma separated --paths flag.
func selectionArg(flagVal string) []string {
	if raw := strings.TrimSpace(os.Getenv("DXVAULT_PATHS_JSON")); raw != "" {
		var list []string
		if json.Unmarshal([]byte(raw), &list) == nil {
			return list
		}
	}
	return splitList(flagVal)
}

func writeJSONStdout(v any) error {
	enc := json.NewEncoder(os.Stdout)
	return enc.Encode(v)
}

func openRepoFlags(fs *flag.FlagSet) (*string, *string) {
	r := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository path")
	p := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository passphrase")
	return r, p
}

func openExistingRepo(rp, pp string) (*repo.Repo, error) {
	if strings.TrimSpace(rp) == "" || strings.TrimSpace(pp) == "" {
		return nil, errors.New("--repo and --passphrase are required")
	}
	return repo.Open(rp, pp)
}

func loadFileShareBackup(r *repo.Repo, id string) (repo.BackupManifest, error) {
	m, err := r.FindBackup(strings.TrimSpace(id))
	if err != nil {
		return m, err
	}
	if m.DiskFormat != repo.DiskFormatFileShare {
		return m, fmt.Errorf("backup %s fayl-share backup-u deyil (%s)", m.BackupID, m.DiskFormat)
	}
	return m, nil
}

// ---------- fileshare-shares ----------

func runFileShareShares(args []string) error {
	fs := flag.NewFlagSet("fileshare-shares", flag.ContinueOnError)
	u, t, ins := agentFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := newAgentConn(*u, *t, *ins)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resp, err := a.do(ctx, http.MethodGet, "/v1/fs/shares", nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(os.Stdout, resp.Body)
	return err
}

// ---------- fileshare-backup ----------

func runFileShareBackup(args []string) error {
	fs := flag.NewFlagSet("fileshare-backup", flag.ContinueOnError)
	u, t, ins := agentFlags(fs)
	rp, pp := openRepoFlags(fs)
	srcPath := fs.String("path", "", "share folder on the agent host (e.g. D:\\Shares\\Finance)")
	shareKey := fs.String("share-key", "", "stable key of the share (manifests are grouped by it)")
	name := fs.String("name", "", "display name stored in the manifest")
	include := fs.String("include", "", "comma separated include masks")
	exclude := fs.String("exclude", "", "comma separated exclude masks")
	useSnap := fs.Bool("snapshot", true, "read from a VSS snapshot")
	acl := fs.Bool("acl", true, "store NTFS permissions")
	timeout := fs.Duration("timeout", 600*time.Minute, "timeout")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*srcPath) == "" || strings.TrimSpace(*shareKey) == "" {
		return errors.New("--path and --share-key are required")
	}
	a, err := newAgentConn(*u, *t, *ins)
	if err != nil {
		return err
	}
	baseCtx, baseCancel := context.WithTimeout(context.Background(), *timeout)
	defer baseCancel()
	ctrl := newJobController(baseCtx)
	defer ctrl.cancel()
	ctrl.startStdinListener()

	if strings.TrimSpace(*rp) == "" || strings.TrimSpace(*pp) == "" {
		return errors.New("--repo and --passphrase are required")
	}
	r, err := openOrInitAgentRepo(*rp, *pp)
	if err != nil {
		return err
	}
	defer r.Close()

	masks := agent.FileMasks{Include: splitList(*include), Exclude: splitList(*exclude)}
	m, st, err := fileShareBackup(ctrl.ctx, ctrl, r, a, fileShareParams{
		Path: strings.TrimSpace(*srcPath), Key: "fs-" + strings.TrimSpace(*shareKey), Name: strings.TrimSpace(*name),
		Masks: masks, Snapshot: *useSnap, ACL: *acl,
	})
	if err != nil {
		return err
	}
	m.Files = nil // catalog stays in the repository; keep stdout small
	return printBackupOutput(m, st, *asJSON)
}

type fileShareParams struct {
	Path     string
	Key      string
	Name     string
	Masks    agent.FileMasks
	Snapshot bool
	ACL      bool
}

func fileShareBackup(ctx context.Context, ctrl *jobController, r *repo.Repo, a *agentConn, p fileShareParams) (repo.BackupManifest, repo.BackupStats, error) {
	prev, err := r.FindLatestFileShare(p.Key)
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	prevFiles := map[string]repo.ManifestFile{}
	known := map[string]agent.KnownFile{}
	if prev != nil {
		for _, f := range prev.Files {
			prevFiles[f.Path] = f
			if !f.Dir {
				known[f.Path] = agent.KnownFile{Size: f.Size, MTimeNs: f.MTimeNs}
			}
		}
	}

	// Metadata pass: how many bytes will actually be read (for an honest progress bar).
	var scan struct {
		Entries []agent.ScanEntry `json:"entries"`
	}
	if err := a.postJSON(ctx, "/v1/fs/scan", map[string]any{"path": p.Path, "include": p.Masks.Include, "exclude": p.Masks.Exclude}, &scan); err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	var toRead int64
	for _, e := range scan.Entries {
		if k, ok := known[e.Path]; !e.Dir && (!ok || k.Size != e.Size || k.MTimeNs != e.MTimeNs) {
			toRead += e.Size
		}
	}
	fmt.Fprintf(os.Stderr, "File share %s: %d entries, %s to read (previous catalog: %d files)\n",
		p.Path, len(scan.Entries), formatBytes(toRead), len(known))

	name := p.Name
	if name == "" {
		name = p.Path
	}
	body, _ := json.Marshal(map[string]any{
		"path": p.Path, "use_snapshot": p.Snapshot, "acl": p.ACL, "known": known,
		"include": p.Masks.Include, "exclude": p.Masks.Exclude,
	})
	resp, err := a.do(ctx, http.MethodPost, "/v1/fs/backup", bytes.NewReader(body), "application/json")
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	defer resp.Body.Close()
	tech := strings.TrimSpace(resp.Header.Get("X-DXVault-Snapshot-Tech"))
	if tech == "" {
		tech = "fileshare"
	}

	session, err := r.BeginBackup(name, p.Key, "agent://"+a.baseURL, tech)
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	session.SetChainMetadata("full", "", repo.DiskFormatFileShare)
	committed := false
	defer func() {
		if !committed {
			session.Abort()
		}
	}()

	total := toRead
	if total <= 0 {
		total = 1
	}
	pr := newControlledProgressReader(&trailerCheckedReader{src: resp.Body, resp: resp}, ctrl, 0, name, 0, total)
	tr := tar.NewReader(pr)
	st := repo.FileShareStats{SourcePath: p.Path, Include: p.Masks.Include, Exclude: p.Masks.Exclude}
	seen := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return repo.BackupManifest{}, repo.BackupStats{}, err
		}
		rel, err := repo.CleanCatalogPath(hdr.Name)
		if err != nil {
			continue
		}
		mt, _ := strconv.ParseInt(hdr.PAXRecords[agent.PaxMTime], 10, 64)
		if mt == 0 {
			mt = hdr.ModTime.UnixNano()
		}
		attrs, _ := strconv.ParseUint(hdr.PAXRecords[agent.PaxAttrs], 10, 32)
		entry := repo.ManifestFile{Path: rel, MTimeNs: mt, Mode: uint32(hdr.Mode), Attrs: uint32(attrs), SDDL: hdr.PAXRecords[agent.PaxACL]}
		seen[rel] = true
		if hdr.Typeflag == tar.TypeDir {
			entry.Dir = true
			st.Dirs++
			session.AddFile(entry)
			continue
		}
		old, hadOld := prevFiles[rel]
		switch {
		case hdr.PAXRecords[agent.PaxErr] != "":
			st.Errors++
			fmt.Fprintf(os.Stderr, "WARN: %s oxunmadı: %s\n", rel, hdr.PAXRecords[agent.PaxErr])
			if !hadOld || old.Dir {
				continue
			}
			entry = old // keep the last good version in the catalog
			st.Unchanged++
		case hdr.PAXRecords[agent.PaxSame] == "1":
			if !hadOld {
				return repo.BackupManifest{}, repo.BackupStats{}, fmt.Errorf("agent %s üçün 'dəyişməyib' dedi, amma əvvəlki kataloqda yoxdur", rel)
			}
			entry.Size, entry.SHA256, entry.Chunks = old.Size, old.SHA256, old.Chunks
			st.Unchanged++
		default:
			refs, n, sum, err := session.WriteFileData(tr)
			if err != nil {
				return repo.BackupManifest{}, repo.BackupStats{}, fmt.Errorf("%s: %w", rel, err)
			}
			entry.Size, entry.SHA256, entry.Chunks = n, sum, refs
			st.ReadBytes += n
			if hadOld {
				st.ChangedFiles++
			} else {
				st.NewFiles++
			}
		}
		st.Files++
		st.TotalBytes += entry.Size
		session.AddFile(entry)
	}
	for k, f := range prevFiles {
		if !f.Dir && !seen[k] {
			st.DeletedFiles++
		}
	}
	session.SetFileShareStats(st)
	m, stats, err := session.Commit()
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	committed = true
	fmt.Fprintf(os.Stderr, "Done: %d files (%d new, %d changed, %d unchanged, %d deleted), read %s\n",
		st.Files, st.NewFiles, st.ChangedFiles, st.Unchanged, st.DeletedFiles, formatBytes(st.ReadBytes))
	return m, stats, nil
}

// ---------- fileshare-browse ----------

type browseEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Dir     bool   `json:"dir"`
	Size    int64  `json:"size"`
	MTimeNs int64  `json:"mtime_ns"`
	Files   int    `json:"files,omitempty"`
}

func runFileShareBrowse(args []string) error {
	fs := flag.NewFlagSet("fileshare-browse", flag.ContinueOnError)
	rp, pp := openRepoFlags(fs)
	backupID := fs.String("backup", "", "backup id")
	dir := fs.String("dir", "", "directory inside the share ('' = root)")
	search := fs.String("search", "", "case-insensitive name search across the whole catalog")
	if err := fs.Parse(args); err != nil {
		return err
	}
	r, err := openExistingRepo(*rp, *pp)
	if err != nil {
		return err
	}
	defer r.Close()
	m, err := loadFileShareBackup(r, *backupID)
	if err != nil {
		return err
	}
	entries := browseCatalog(m.Files, *dir, *search)
	return writeJSONStdout(map[string]any{
		"backup_id": m.BackupID, "created_utc": m.CreatedUTC, "dir": strings.Trim(strings.ReplaceAll(*dir, "\\", "/"), "/"),
		"stats": m.FileShare, "entries": entries,
	})
}

// browseCatalog lists the direct children of dir (directories with aggregated size/count), or search hits.
func browseCatalog(files []repo.ManifestFile, dir, search string) []browseEntry {
	dir = strings.Trim(strings.ReplaceAll(dir, "\\", "/"), "/")
	out := []browseEntry{}
	if q := strings.ToLower(strings.TrimSpace(search)); q != "" {
		for _, f := range files {
			if strings.Contains(strings.ToLower(path.Base(f.Path)), q) {
				out = append(out, browseEntry{Name: path.Base(f.Path), Path: f.Path, Dir: f.Dir, Size: f.Size, MTimeNs: f.MTimeNs})
				if len(out) >= 500 {
					break
				}
			}
		}
		return out
	}
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	idx := map[string]int{}
	for _, f := range files {
		if !strings.HasPrefix(f.Path, prefix) || f.Path == dir {
			continue
		}
		rest := strings.TrimPrefix(f.Path, prefix)
		child, below, nested := strings.Cut(rest, "/")
		_ = below
		i, ok := idx[child]
		if !ok {
			i = len(out)
			idx[child] = i
			out = append(out, browseEntry{Name: child, Path: prefix + child, Dir: f.Dir || nested})
		}
		e := &out[i]
		if nested {
			e.Dir = true
			if !f.Dir {
				e.Size += f.Size
				e.Files++
			}
			if f.MTimeNs > e.MTimeNs {
				e.MTimeNs = f.MTimeNs
			}
		} else {
			if f.MTimeNs > e.MTimeNs || !e.Dir {
				e.MTimeNs = f.MTimeNs
			}
			if !f.Dir {
				e.Size = f.Size
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

// ---------- fileshare-versions ----------

type fileVersion struct {
	BackupID   string    `json:"backup_id"`
	CreatedUTC time.Time `json:"created_utc"`
	Size       int64     `json:"size"`
	MTimeNs    int64     `json:"mtime_ns"`
	SHA256     string    `json:"sha256"`
	State      string    `json:"state"` // new | changed | deleted
}

func runFileShareVersions(args []string) error {
	fs := flag.NewFlagSet("fileshare-versions", flag.ContinueOnError)
	rp, pp := openRepoFlags(fs)
	shareKey := fs.String("share-key", "", "share key")
	filePath := fs.String("path", "", "file path inside the share")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rel, err := repo.CleanCatalogPath(*filePath)
	if err != nil {
		return err
	}
	r, err := openExistingRepo(*rp, *pp)
	if err != nil {
		return err
	}
	defer r.Close()
	all, err := r.ListBackups()
	if err != nil {
		return err
	}
	key := "fs-" + strings.TrimSpace(*shareKey)
	var chain []repo.BackupManifest
	for _, m := range all {
		if m.VMMoRef == key && m.DiskFormat == repo.DiskFormatFileShare {
			chain = append(chain, m)
		}
	}
	sort.Slice(chain, func(i, j int) bool { return chain[i].CreatedUTC.Before(chain[j].CreatedUTC) })
	return writeJSONStdout(map[string]any{"path": rel, "versions": fileVersions(chain, rel)})
}

// fileVersions returns the points (oldest first in input) where a file appeared, changed or vanished; newest first.
func fileVersions(chain []repo.BackupManifest, rel string) []fileVersion {
	var out []fileVersion
	lastSum, present := "", false
	for _, m := range chain {
		var cur *repo.ManifestFile
		for i := range m.Files {
			if m.Files[i].Path == rel && !m.Files[i].Dir {
				cur = &m.Files[i]
				break
			}
		}
		switch {
		case cur == nil && present:
			out = append(out, fileVersion{BackupID: m.BackupID, CreatedUTC: m.CreatedUTC, State: "deleted"})
			present, lastSum = false, ""
		case cur != nil && (!present || cur.SHA256 != lastSum):
			state := "changed"
			if !present {
				state = "new"
			}
			out = append(out, fileVersion{BackupID: m.BackupID, CreatedUTC: m.CreatedUTC, Size: cur.Size, MTimeNs: cur.MTimeNs, SHA256: cur.SHA256, State: state})
			present, lastSum = true, cur.SHA256
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// ---------- fileshare-zip ----------

func runFileShareZip(args []string) error {
	fs := flag.NewFlagSet("fileshare-zip", flag.ContinueOnError)
	rp, pp := openRepoFlags(fs)
	backupID := fs.String("backup", "", "backup id")
	paths := fs.String("paths", "", "comma separated paths ('' = whole share)")
	out := fs.String("out", "-", "zip output file ('-' = stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	r, err := openExistingRepo(*rp, *pp)
	if err != nil {
		return err
	}
	defer r.Close()
	m, err := loadFileShareBackup(r, *backupID)
	if err != nil {
		return err
	}
	var w io.Writer = os.Stdout
	if *out != "-" {
		f, err := os.Create(*out)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	return writeZip(r, repo.SelectFiles(m.Files, selectionArg(*paths)), w)
}

func writeZip(r *repo.Repo, files []repo.ManifestFile, w io.Writer) error {
	zw := zip.NewWriter(w)
	for _, f := range files {
		h := &zip.FileHeader{Name: f.Path, Method: zip.Deflate, Modified: time.Unix(0, f.MTimeNs)}
		if f.Dir {
			h.Name += "/"
			h.Method = zip.Store
			if _, err := zw.CreateHeader(h); err != nil {
				return err
			}
			continue
		}
		fw, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		if err := r.ReadFileTo(f, fw); err != nil {
			return err
		}
	}
	return zw.Close()
}

// ---------- fileshare-restore ----------

type fsRestoreResult struct {
	Mode       string               `json:"mode"`
	DryRun     bool                 `json:"dry_run"`
	Root       string               `json:"root"`
	Restore    int                  `json:"restore_files"`
	RestoreB   int64                `json:"restore_bytes"`
	Unchanged  int                  `json:"unchanged_files"`
	NewFiles   []string             `json:"new_files,omitempty"`
	NewCount   int                  `json:"new_count"`
	Sample     []string             `json:"sample,omitempty"`
	Report     *agent.RestoreReport `json:"report,omitempty"`
	Prune      *agent.RestoreReport `json:"prune,omitempty"`
	BackupID   string               `json:"backup_id"`
	BackupTime time.Time            `json:"backup_time"`
}

func runFileShareRestore(args []string) error {
	fs := flag.NewFlagSet("fileshare-restore", flag.ContinueOnError)
	u, t, ins := agentFlags(fs)
	rp, pp := openRepoFlags(fs)
	backupID := fs.String("backup", "", "backup id")
	mode := fs.String("mode", "files", "files | share | rollback")
	paths := fs.String("paths", "", "comma separated paths (files mode)")
	root := fs.String("root", "", "target folder on the agent ('' = original share path)")
	conflict := fs.String("conflict", agent.ConflictKeepBoth, "overwrite | keepboth | ifolder | skip")
	deleteNew := fs.Bool("delete-new", false, "rollback: move files created after the restore point to .dxvault-rollback-<date>")
	dryRun := fs.Bool("dry-run", false, "only report what would change")
	timeout := fs.Duration("timeout", 600*time.Minute, "timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := newAgentConn(*u, *t, *ins)
	if err != nil {
		return err
	}
	r, err := openExistingRepo(*rp, *pp)
	if err != nil {
		return err
	}
	defer r.Close()
	m, err := loadFileShareBackup(r, *backupID)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	target := strings.TrimSpace(*root)
	if target == "" && m.FileShare != nil {
		target = m.FileShare.SourcePath
	}
	if target == "" {
		return errors.New("--root is required")
	}
	res := fsRestoreResult{Mode: *mode, DryRun: *dryRun, Root: target, BackupID: m.BackupID, BackupTime: m.CreatedUTC}

	var selected []repo.ManifestFile
	pol := *conflict
	switch *mode {
	case "files":
		if len(selectionArg(*paths)) == 0 {
			return errors.New("--paths is required in files mode")
		}
		selected = repo.SelectFiles(m.Files, selectionArg(*paths))
	case "share":
		selected = repo.SelectFiles(m.Files, nil)
	case "rollback":
		pol = agent.ConflictOverwrite
		var masks agent.FileMasks
		if m.FileShare != nil {
			masks = agent.FileMasks{Include: m.FileShare.Include, Exclude: m.FileShare.Exclude}
		}
		var scan struct {
			Entries []agent.ScanEntry `json:"entries"`
		}
		if err := a.postJSON(ctx, "/v1/fs/scan", map[string]any{"path": target, "include": masks.Include, "exclude": masks.Exclude}, &scan); err != nil {
			return err
		}
		var newFiles []string
		selected, newFiles, res.Unchanged = rollbackPlan(m.Files, scan.Entries)
		res.NewCount = len(newFiles)
		if *deleteNew {
			res.NewFiles = newFiles
		} else if len(newFiles) > 50 {
			res.NewFiles = newFiles[:50]
		} else {
			res.NewFiles = newFiles
		}
	default:
		return fmt.Errorf("unknown mode %q", *mode)
	}
	for _, f := range selected {
		if !f.Dir {
			res.Restore++
			res.RestoreB += f.Size
			if len(res.Sample) < 50 {
				res.Sample = append(res.Sample, f.Path)
			}
		}
	}
	if *dryRun {
		return writeJSONStdout(res)
	}

	if len(selected) > 0 {
		rep, err := pushRestoreTar(ctx, a, r, selected, target, pol)
		res.Report = &rep
		if err != nil {
			return err
		}
	}
	if *mode == "rollback" && *deleteNew && len(res.NewFiles) > 0 {
		var prune agent.RestoreReport
		if err := a.postJSON(ctx, "/v1/fs/prune", map[string]any{"root": target, "paths": res.NewFiles}, &prune); err != nil {
			return err
		}
		res.Prune = &prune
	}
	if len(res.NewFiles) > 50 {
		res.NewFiles = res.NewFiles[:50]
	}
	return writeJSONStdout(res)
}

// rollbackPlan compares the catalog with the live folder: files that differ or are missing get restored,
// files that exist only live are "new" (created after the restore point).
func rollbackPlan(catalog []repo.ManifestFile, live []agent.ScanEntry) (restore []repo.ManifestFile, newFiles []string, unchanged int) {
	liveMap := make(map[string]agent.ScanEntry, len(live))
	for _, e := range live {
		liveMap[e.Path] = e
	}
	inCatalog := make(map[string]bool, len(catalog))
	for _, f := range repo.SelectFiles(catalog, nil) {
		inCatalog[f.Path] = true
		l, ok := liveMap[f.Path]
		if f.Dir {
			if !ok {
				restore = append(restore, f)
			}
			continue
		}
		if ok && !l.Dir && l.Size == f.Size && l.MTimeNs == f.MTimeNs {
			unchanged++
			continue
		}
		restore = append(restore, f)
	}
	for _, e := range live {
		if !e.Dir && !inCatalog[e.Path] {
			newFiles = append(newFiles, e.Path)
		}
	}
	sort.Strings(newFiles)
	return restore, newFiles, unchanged
}

func pushRestoreTar(ctx context.Context, a *agentConn, r *repo.Repo, files []repo.ManifestFile, root, conflict string) (agent.RestoreReport, error) {
	pr, pw := io.Pipe()
	go func() {
		tw := tar.NewWriter(pw)
		for _, f := range files {
			hdr := &tar.Header{
				Name: f.Path, ModTime: time.Unix(0, f.MTimeNs), Mode: 0o644, Format: tar.FormatPAX,
				PAXRecords: map[string]string{agent.PaxMTime: strconv.FormatInt(f.MTimeNs, 10)},
			}
			if f.Attrs != 0 {
				hdr.PAXRecords[agent.PaxAttrs] = strconv.FormatUint(uint64(f.Attrs), 10)
			}
			if f.SDDL != "" {
				hdr.PAXRecords[agent.PaxACL] = f.SDDL
			}
			if f.Dir {
				hdr.Typeflag, hdr.Name, hdr.Mode = tar.TypeDir, f.Path+"/", 0o755
				if err := tw.WriteHeader(hdr); err != nil {
					_ = pw.CloseWithError(err)
					return
				}
				continue
			}
			hdr.Typeflag, hdr.Size = tar.TypeReg, f.Size
			if err := tw.WriteHeader(hdr); err != nil {
				_ = pw.CloseWithError(err)
				return
			}
			if err := r.ReadFileTo(f, tw); err != nil {
				_ = pw.CloseWithError(err)
				return
			}
		}
		_ = pw.CloseWithError(tw.Close())
	}()
	q := url.Values{"root": {root}, "conflict": {conflict}}
	resp, err := a.do(ctx, http.MethodPost, "/v1/fs/restore?"+q.Encode(), pr, "application/x-tar")
	_ = pr.Close()
	if err != nil {
		return agent.RestoreReport{}, err
	}
	defer resp.Body.Close()
	var rep agent.RestoreReport
	if err := json.NewDecoder(resp.Body).Decode(&rep); err != nil {
		return rep, err
	}
	return rep, nil
}
