package walker_test

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/internal/testutil"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/walker"
)

func TestFS_WalkPathsFile(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "repo")
	outside := filepath.Join(base, "outside")
	secret := filepath.Join(outside, "secret.txt")
	testutil.MustWriteFile(t, secret, []byte("secret"))
	testutil.MustWriteFile(t, filepath.Join(root, "a.txt"), []byte("a"))
	testutil.MustWriteFile(t, filepath.Join(root, "dir", "b.txt"), []byte("b"))
	testutil.MustWriteFile(t, filepath.Join(root, ".git", "config"), []byte("config"))
	testutil.MustWriteFile(t, filepath.Join(root, "skipped", "c.txt"), []byte("c"))
	testutil.MustWriteFile(t, filepath.Join(root, "unlisted.txt"), []byte("unlisted"))

	listed := []string{
		"a.txt",
		filepath.Join("dir", "b.txt"),
		"a.txt",
		"dir",
		"missing.txt",
		filepath.Join("..", "outside", "secret.txt"),
		secret,
		filepath.Join(".git", "config"),
		filepath.Join("skipped", "c.txt"),
	}
	if os.Symlink(secret, filepath.Join(root, "file-link.txt")) == nil &&
		os.Symlink(outside, filepath.Join(root, "dir-link")) == nil {
		listed = append(listed, "file-link.txt", filepath.Join("dir-link", "secret.txt"))
	}

	pathsFile := filepath.Join(base, "paths.bin")
	require.NoError(t, os.WriteFile(pathsFile, []byte(strings.Join(listed, "\x00")+"\x00"), 0o600))

	got := map[string]string{}
	err := walker.NewFS().Walk(root, walker.Option{PathsFile: pathsFile, SkipDirs: []string{"skipped"}},
		func(filePath string, _ os.FileInfo, opener analyzer.Opener) error {
			f, err := opener()
			require.NoError(t, err)
			defer f.Close()
			b, err := io.ReadAll(f)
			require.NoError(t, err)
			got[filePath] = string(b)
			return nil
		})

	require.NoError(t, err)
	assert.Equal(t, map[string]string{"a.txt": "a", "dir/b.txt": "b"}, got)
}

func TestFS_WalkPathsFileMissing(t *testing.T) {
	err := walker.NewFS().Walk(t.TempDir(), walker.Option{PathsFile: filepath.Join(t.TempDir(), "missing.bin")},
		func(string, os.FileInfo, analyzer.Opener) error { return nil })

	require.ErrorContains(t, err, "read paths file")
}

func TestFS_WalkPathsFileSingleFileRoot(t *testing.T) {
	target := filepath.Join(t.TempDir(), "Dockerfile")
	testutil.MustWriteFile(t, target, []byte("FROM scratch"))
	pathsFile := filepath.Join(t.TempDir(), "paths.bin")
	testutil.MustWriteFile(t, pathsFile, []byte("other.txt\x00"))

	var got []string
	err := walker.NewFS().Walk(target, walker.Option{PathsFile: pathsFile},
		func(filePath string, _ os.FileInfo, _ analyzer.Opener) error {
			got = append(got, filePath)
			return nil
		})

	require.NoError(t, err)
	assert.Equal(t, []string{"."}, got)
}
