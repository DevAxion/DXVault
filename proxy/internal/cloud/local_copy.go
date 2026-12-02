package cloud

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

type localCopyBackend struct {
	root string
}

func newLocalCopyBackend(destPath string) (*localCopyBackend, error) {
	if strings.TrimSpace(destPath) == "" {
		return nil, errors.New("dest_path is required for local-copy")
	}
	abs, err := filepath.Abs(destPath)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o750); err != nil {
		return nil, err
	}
	return &localCopyBackend{root: abs}, nil
}

func (l *localCopyBackend) List(_ context.Context) (map[string]RemoteFile, error) {
	out := make(map[string]RemoteFile)
	err := filepath.WalkDir(l.root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(d.Name(), ".tmp") {
			return err
		}
		rel, rErr := filepath.Rel(l.root, p)
		if rErr != nil {
			return rErr
		}
		fi, iErr := d.Info()
		if iErr != nil {
			return iErr
		}
		key := filepath.ToSlash(rel)
		out[key] = RemoteFile{RelPath: key, Size: fi.Size()}
		return nil
	})
	return out, err
}

func (l *localCopyBackend) Put(_ context.Context, relPath, localPath string, _ int64) error {
	dst := filepath.Join(l.root, filepath.FromSlash(relPath))
	return copyFileAtomic(localPath, dst)
}

func (l *localCopyBackend) Get(_ context.Context, relPath, localPath string) error {
	src := filepath.Join(l.root, filepath.FromSlash(relPath))
	return copyFileAtomic(src, localPath)
}
