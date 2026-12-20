package acquisition

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func archive(t *testing.T, name, body string, mode os.FileMode) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	h := &zip.FileHeader{Name: name, Method: zip.Deflate}
	h.SetMode(mode)
	f, err := w.CreateHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte(body))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
func TestURLs(t *testing.T) {
	for _, s := range []string{"http://github.com/a/b", "https://evil.invalid/a/b", "https://github.com/a/../b", "https://user:pass@github.com/a/b", "https://github.com/a/b?q=x"} {
		if _, err := GitHubURL(s); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
	if s, err := GitHubURL("https://github.com/example/repo.git"); err != nil || s != "https://codeload.github.com/example/repo/zip/HEAD" {
		t.Fatal(s, err)
	}
}
func TestExtraction(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode os.FileMode
		bad  bool
	}{{"repo/a.txt", 0600, false}, {"repo/../../escape", 0600, true}, {"/repo/a", 0600, true}, {"repo/.git/config", 0600, true}, {"repo/C:drive", 0600, true}} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := extractBytes(t, archive(t, tc.name, "inert", tc.mode), t.TempDir())
			if (err != nil) != tc.bad {
				t.Fatalf("unexpected error %v", err)
			}
		})
	}
}
func FuzzExtract(f *testing.F) {
	f.Add([]byte("invalid zip"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 100000 {
			t.Skip()
		}
		extractBytes(t, data, t.TempDir())
	})
}

func extractBytes(t testing.TB, data []byte, root string) ([]string, error) {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	return extract(context.Background(), reader, root)
}

type entry struct {
	name, body string
	mode       os.FileMode
}

func archiveOf(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Store}
		h.SetMode(e.mode)
		out, err := w.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		out.Write([]byte(e.body))
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// B3: unsupported entries are skipped and reported instead of aborting the scan.
func TestUnsupportedEntriesSkipped(t *testing.T) {
	root := t.TempDir()
	data := archiveOf(t,
		entry{"repo/a.txt", "inert", 0600},
		entry{"repo/link", "a.txt", os.ModeSymlink | 0700},
		entry{"repo/big.bin", strings.Repeat("x", maxMember+1), 0600},
	)
	skipped, err := extractBytes(t, data, root)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 2 {
		t.Fatalf("skipped = %v, want link and oversized member", skipped)
	}
	if _, err := os.Lstat(filepath.Join(root, "link")); !os.IsNotExist(err) {
		t.Fatal("symlink must not be materialized")
	}
	if _, err := os.Stat(filepath.Join(root, "a.txt")); err != nil {
		t.Fatal("regular file missing")
	}
}

// B3: archives over the file budget yield a truncated, reported snapshot.
func TestFileBudgetTruncates(t *testing.T) {
	entries := []entry{}
	for i := 0; i < maxEntries+5; i++ {
		entries = append(entries, entry{fmt.Sprintf("repo/f%05d.txt", i), "x", 0600})
	}
	skipped, err := extractBytes(t, archiveOf(t, entries...), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], "file limit") {
		t.Fatalf("skipped = %v", skipped)
	}
}
