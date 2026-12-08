package agent

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PAX record keys used by the file-share tar protocol between agent and proxy.
const (
	PaxSame  = "DXVAULT.same"  // "1": file unchanged since the catalog the proxy sent, no data follows
	PaxSize  = "DXVAULT.size"  // real size of an unchanged file
	PaxMTime = "DXVAULT.mtime" // modification time, unix nanoseconds
	PaxAttrs = "DXVAULT.attrs" // Windows file attributes
	PaxACL   = "DXVAULT.acl"   // Windows security descriptor (SDDL)
	PaxErr   = "DXVAULT.err"   // file could not be read; entry carries no data
)

// ShareInfo is an SMB share (or local folder) offered for file-share backup.
type ShareInfo struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Description string `json:"description,omitempty"`
}

// ListShares returns the non-special SMB shares of a Windows host. Other systems return none.
func ListShares(ctx context.Context) ([]ShareInfo, error) {
	if runtime.GOOS != "windows" {
		return []ShareInfo{}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ps := `@(Get-SmbShare | Where-Object { -not $_.Special -and $_.Path } | Select-Object Name,Path,Description) | ConvertTo-Json -Compress`
	out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", ps).Output()
	if err != nil {
		return nil, fmt.Errorf("Get-SmbShare: %w", err)
	}
	var raw []struct{ Name, Path, Description string }
	txt := strings.TrimSpace(string(out))
	if txt == "" {
		return []ShareInfo{}, nil
	}
	if strings.HasPrefix(txt, "{") {
		txt = "[" + txt + "]"
	}
	if err := json.Unmarshal([]byte(txt), &raw); err != nil {
		return nil, err
	}
	res := make([]ShareInfo, 0, len(raw))
	for _, s := range raw {
		res = append(res, ShareInfo{Name: s.Name, Path: s.Path, Description: s.Description})
	}
	return res, nil
}

// FileMasks filters files by glob patterns (matched case-insensitively against the name and the relative path).
type FileMasks struct {
	Include []string `json:"include,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
}

func maskMatch(pattern, rel string) bool {
	pattern = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(pattern), "\\", "/"))
	if pattern == "" {
		return false
	}
	rel = strings.ToLower(rel)
	if ok, _ := path.Match(pattern, path.Base(rel)); ok {
		return true
	}
	if ok, _ := path.Match(pattern, rel); ok {
		return true
	}
	// "dir/*" style or a folder name matches everything below it.
	trim := strings.TrimSuffix(strings.TrimSuffix(pattern, "*"), "/")
	return trim != "" && !strings.ContainsAny(trim, "*?[") && (rel == trim || strings.HasPrefix(rel, trim+"/") || strings.Contains("/"+rel+"/", "/"+trim+"/"))
}

// ExcludesDir reports whether a whole directory is excluded.
func (m FileMasks) ExcludesDir(rel string) bool {
	for _, p := range m.Exclude {
		if maskMatch(p, rel) {
			return true
		}
	}
	return false
}

// Allows reports whether a file passes the include/exclude masks.
func (m FileMasks) Allows(rel string) bool {
	for _, p := range m.Exclude {
		if maskMatch(p, rel) {
			return false
		}
	}
	if len(m.Include) == 0 {
		return true
	}
	for _, p := range m.Include {
		if maskMatch(p, rel) {
			return true
		}
	}
	return false
}

// ScanEntry is one file or directory found by ScanTree.
type ScanEntry struct {
	Path    string `json:"p"`
	Dir     bool   `json:"d,omitempty"`
	Size    int64  `json:"s,omitempty"`
	MTimeNs int64  `json:"m"`
}

// KnownFile is what the previous catalog recorded for a path (used for change detection).
type KnownFile struct {
	Size    int64 `json:"s"`
	MTimeNs int64 `json:"m"`
}

// walkShare visits entries below root that pass the masks, skipping DXVault quarantine folders.
func walkShare(ctx context.Context, root string, masks FileMasks, fn func(rel, abs string, info os.FileInfo) error) error {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	return filepath.WalkDir(absRoot, func(p string, d os.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil || p == absRoot {
			return nil
		}
		rel, err := filepath.Rel(absRoot, p)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".dxvault-rollback-") || strings.EqualFold(d.Name(), "System Volume Information") || d.Name() == "$RECYCLE.BIN" || masks.ExcludesDir(rel) {
				return filepath.SkipDir
			}
		} else if !d.Type().IsRegular() || !masks.Allows(rel) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		return fn(rel, p, info)
	})
}

// ScanTree lists the live state of a folder (used by rollback to find changed and new files).
func ScanTree(ctx context.Context, root string, masks FileMasks) ([]ScanEntry, error) {
	if _, err := os.Stat(root); err != nil {
		return nil, err
	}
	var out []ScanEntry
	err := walkShare(ctx, root, masks, func(rel, _ string, info os.FileInfo) error {
		e := ScanEntry{Path: rel, Dir: info.IsDir(), MTimeNs: info.ModTime().UnixNano()}
		if !e.Dir {
			e.Size = info.Size()
		}
		out = append(out, e)
		return nil
	})
	return out, err
}

// FileShareStreamOptions controls StreamFileShare.
type FileShareStreamOptions struct {
	Masks FileMasks
	Known map[string]KnownFile
	ACL   bool
	// Workers read files ahead in parallel (0 = default).
	Workers int
}

// StreamFileShare writes a tar of root. Files whose size and mtime match Known are sent as header-only
// "same" entries, so only new/changed files are read from disk.
func StreamFileShare(ctrl *Controller, root string, opt FileShareStreamOptions, w io.Writer) error {
	if ctrl == nil {
		ctrl = NewController(context.Background())
		defer ctrl.Cancel()
	}
	ctx, cancel := context.WithCancel(ctrl.ctx)

	workers := opt.Workers
	if workers <= 0 {
		workers = defaultReadWorkers
	}

	// Read-ahead pipeline: the walker queues entries in tar order; workers prepare them in parallel
	// (attributes, ACL and — for small files — the content); the writer below emits them strictly in
	// order. Per-file latency (antivirus, ACL lookup, SMB round trips) then overlaps instead of adding up.
	// Memory stays bounded: at most readAheadItems entries wait, each holding at most smallFileMax bytes.
	ordered := make(chan *shareItem, readAheadItems)
	work := make(chan *shareItem, readAheadItems)
	walkErr := make(chan error, 1)
	go func() {
		defer close(ordered)
		defer close(work)
		walkErr <- walkShare(ctx, root, opt.Masks, func(rel, abs string, info os.FileInfo) error {
			it := &shareItem{rel: rel, abs: abs, info: info, done: make(chan struct{})}
			select {
			case ordered <- it:
			case <-ctx.Done():
				return ctx.Err()
			}
			select {
			case work <- it:
			case <-ctx.Done():
				return ctx.Err()
			}
			return nil
		})
	}()
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range work {
				it.prepare(opt)
				close(it.done)
			}
		}()
	}
	defer func() {
		cancel()
		wg.Wait()
	}()

	tw := tar.NewWriter(w)
	for it := range ordered {
		if err := ctrl.waitIfPaused(); err != nil {
			cancel()
			return err
		}
		select {
		case <-it.done:
		case <-ctx.Done():
			return ctx.Err()
		}
		if err := it.write(tw); err != nil {
			cancel()
			return err
		}
	}
	if err := <-walkErr; err != nil {
		return err
	}
	return tw.Close()
}

const (
	defaultReadWorkers = 8
	readAheadItems     = 64
	smallFileMax       = 1 << 20 // files up to 1 MiB are read ahead in full; larger ones stream in order
)

type shareItem struct {
	rel, abs string
	info     os.FileInfo
	done     chan struct{}

	hdr   *tar.Header
	data  []byte // content of a small changed file, read ahead
	large bool   // changed file streamed by the writer itself
}

// prepare runs on a worker: builds the tar header and reads small changed files.
func (it *shareItem) prepare(opt FileShareStreamOptions) {
	info := it.info
	hdr := &tar.Header{
		Name:       it.rel,
		ModTime:    info.ModTime(),
		Mode:       int64(info.Mode().Perm()),
		Format:     tar.FormatPAX,
		PAXRecords: map[string]string{PaxMTime: strconv.FormatInt(info.ModTime().UnixNano(), 10)},
	}
	it.hdr = hdr
	if attrs := fileAttributes(it.abs); attrs != 0 {
		hdr.PAXRecords[PaxAttrs] = strconv.FormatUint(uint64(attrs), 10)
	}
	if opt.ACL {
		if sddl := readACL(it.abs); sddl != "" {
			hdr.PAXRecords[PaxACL] = sddl
		}
	}
	if info.IsDir() {
		hdr.Typeflag = tar.TypeDir
		hdr.Name = it.rel + "/"
		return
	}
	hdr.Typeflag = tar.TypeReg
	if k, ok := opt.Known[it.rel]; ok && k.Size == info.Size() && k.MTimeNs == info.ModTime().UnixNano() {
		hdr.PAXRecords[PaxSame] = "1"
		hdr.PAXRecords[PaxSize] = strconv.FormatInt(info.Size(), 10)
		return
	}
	if info.Size() > smallFileMax {
		it.large = true
		return
	}
	data, err := readSmallFile(it.abs, info.Size())
	if err != nil {
		hdr.PAXRecords[PaxErr] = err.Error()
		return
	}
	it.data = data
	hdr.Size = int64(len(data))
}

// readSmallFile reads at most size bytes, so a file growing while it is read cannot break the tar entry.
func readSmallFile(p string, size int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, size)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:n], nil
}

// write runs on the writer goroutine, in tar order.
func (it *shareItem) write(tw *tar.Writer) error {
	hdr := it.hdr
	if !it.large {
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if len(it.data) > 0 {
			if _, err := tw.Write(it.data); err != nil {
				return err
			}
		}
		it.data = nil
		return nil
	}
	f, err := os.Open(it.abs)
	if err != nil {
		hdr.PAXRecords[PaxErr] = err.Error()
		return tw.WriteHeader(hdr)
	}
	defer f.Close()
	hdr.Size = it.info.Size()
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	if _, err := io.CopyN(tw, f, hdr.Size); err != nil {
		return fmt.Errorf("%s: %w", it.rel, err)
	}
	return nil
}

// Conflict policies for file restore.
const (
	ConflictOverwrite = "overwrite"
	ConflictKeepBoth  = "keepboth"
	ConflictIfOlder   = "ifolder"
	ConflictSkip      = "skip"
)

// RestoreReport summarises an ApplyRestoreTar / PruneFiles run.
type RestoreReport struct {
	Written int      `json:"written"`
	Renamed int      `json:"renamed"`
	Skipped int      `json:"skipped"`
	Moved   int      `json:"moved,omitempty"`
	Dirs    int      `json:"dirs"`
	Bytes   int64    `json:"bytes"`
	Errors  []string `json:"errors,omitempty"`
	MovedTo string   `json:"moved_to,omitempty"`
}

func (r *RestoreReport) addErr(format string, a ...any) {
	if len(r.Errors) < 200 {
		r.Errors = append(r.Errors, fmt.Sprintf(format, a...))
	}
}

// safeJoin resolves rel inside root, rejecting absolute paths and "..".
func safeJoin(root, rel string) (string, error) {
	rel = strings.TrimSuffix(strings.ReplaceAll(rel, "\\", "/"), "/")
	clean := path.Clean("/" + rel)
	if clean == "/" {
		return "", fmt.Errorf("unsafe path %q", rel)
	}
	for _, part := range strings.Split(rel, "/") {
		if part == ".." || strings.Contains(part, ":") {
			return "", fmt.Errorf("unsafe path %q", rel)
		}
	}
	return filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(clean, "/"))), nil
}

// KeepBothName returns "name_RESTORED-yyyymmdd-hhmmss.ext" next to target.
func KeepBothName(target string, now time.Time) string {
	ext := filepath.Ext(target)
	return strings.TrimSuffix(target, ext) + "_RESTORED-" + now.Format("20060102-150405") + ext
}

// ApplyRestoreTar extracts a restore tar into root honouring the conflict policy.
func ApplyRestoreTar(src io.Reader, root, conflict string) (RestoreReport, error) {
	var rep RestoreReport
	if strings.TrimSpace(root) == "" {
		return rep, errors.New("restore root is required")
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return rep, err
	}
	now := time.Now()
	type dirMeta struct {
		abs   string
		mtime time.Time
		attrs uint32
		acl   string
	}
	var dirs []dirMeta
	tr := tar.NewReader(src)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return rep, err
		}
		target, err := safeJoin(root, hdr.Name)
		if err != nil {
			rep.addErr("%v", err)
			continue
		}
		mtime := hdr.ModTime
		if ns, err := strconv.ParseInt(hdr.PAXRecords[PaxMTime], 10, 64); err == nil && ns != 0 {
			mtime = time.Unix(0, ns)
		}
		attrs64, _ := strconv.ParseUint(hdr.PAXRecords[PaxAttrs], 10, 32)
		acl := hdr.PAXRecords[PaxACL]

		if hdr.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(target, 0o755); err != nil {
				rep.addErr("%s: %v", hdr.Name, err)
				continue
			}
			rep.Dirs++
			dirs = append(dirs, dirMeta{target, mtime, uint32(attrs64), acl})
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}

		dest := target
		if st, err := os.Stat(target); err == nil {
			switch conflict {
			case ConflictSkip:
				rep.Skipped++
				continue
			case ConflictIfOlder:
				if !st.ModTime().Before(mtime) {
					rep.Skipped++
					continue
				}
			case ConflictKeepBoth:
				if st.Size() == hdr.Size && st.ModTime().Equal(mtime) {
					rep.Skipped++ // identical, nothing to keep twice
					continue
				}
				dest = KeepBothName(target, now)
				rep.Renamed++
			}
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			rep.addErr("%s: %v", hdr.Name, err)
			continue
		}
		tmp := dest + ".dxvault-tmp"
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			rep.addErr("%s: %v", hdr.Name, err)
			continue
		}
		n, cpErr := io.Copy(f, tr)
		clErr := f.Close()
		if cpErr != nil || clErr != nil {
			_ = os.Remove(tmp)
			if cpErr != nil {
				return rep, fmt.Errorf("%s: %w", hdr.Name, cpErr)
			}
			rep.addErr("%s: %v", hdr.Name, clErr)
			continue
		}
		clearReadOnly(dest)
		if err := os.Rename(tmp, dest); err != nil {
			_ = os.Remove(tmp)
			rep.addErr("%s: %v", hdr.Name, err)
			continue
		}
		_ = os.Chtimes(dest, mtime, mtime)
		if acl != "" {
			if err := writeACL(dest, acl); err != nil {
				rep.addErr("%s: ACL: %v", hdr.Name, err)
			}
		}
		if attrs64 != 0 {
			setFileAttributes(dest, uint32(attrs64))
		}
		rep.Written++
		rep.Bytes += n
	}
	// Directory times/ACLs last, deepest first, so file writes do not bump them.
	for i := len(dirs) - 1; i >= 0; i-- {
		d := dirs[i]
		if d.acl != "" {
			_ = writeACL(d.abs, d.acl)
		}
		_ = os.Chtimes(d.abs, d.mtime, d.mtime)
	}
	return rep, nil
}

// PruneFiles moves the listed relative paths out of root into root/.dxvault-rollback-<timestamp>/,
// so a rollback can remove files created after the restore point without destroying them.
func PruneFiles(root string, rels []string) (RestoreReport, error) {
	var rep RestoreReport
	if len(rels) == 0 {
		return rep, nil
	}
	qDir := filepath.Join(root, ".dxvault-rollback-"+time.Now().Format("20060102-150405"))
	rep.MovedTo = qDir
	for _, rel := range rels {
		src, err := safeJoin(root, rel)
		if err != nil {
			rep.addErr("%v", err)
			continue
		}
		dst, _ := safeJoin(qDir, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			rep.addErr("%s: %v", rel, err)
			continue
		}
		if err := os.Rename(src, dst); err != nil {
			rep.addErr("%s: %v", rel, err)
			continue
		}
		rep.Moved++
	}
	return rep, nil
}
