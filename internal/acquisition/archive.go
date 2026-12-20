// Package acquisition downloads bounded GitHub snapshots without invoking Git or checking out code.
package acquisition

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	maxArchive  = 256 << 20 // compressed bytes, spooled to disk
	maxEntries  = 20000
	maxMember   = 2 << 20
	maxExpanded = 100 << 20
)

var repositoryPart = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func GitHubURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "https" || u.Host != "github.com" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("only https://github.com/owner/repository URLs are supported")
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) != 2 {
		return "", fmt.Errorf("expected owner/repository")
	}
	parts[1] = strings.TrimSuffix(parts[1], ".git")
	for _, p := range parts {
		if !repositoryPart.MatchString(p) || p == "." || p == ".." {
			return "", fmt.Errorf("invalid repository name")
		}
	}
	return "https://codeload.github.com/" + parts[0] + "/" + parts[1] + "/zip/HEAD", nil
}

// Fetch uses anonymous HTTPS only, with no credential helpers, hooks, filters or
// submodules. Entries that cannot be safely materialized (links, special files,
// oversized members, budget overflow) are skipped and returned as notes so the
// caller can report partial coverage. Structurally hostile archives still fail.
func Fetch(ctx context.Context, raw string) (string, []string, func(), error) {
	endpoint, err := GitHubURL(raw)
	if err != nil {
		return "", nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", nil, nil, err
	}
	client := &http.Client{Timeout: 120 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("archive redirects are forbidden") }}
	response, err := client.Do(req)
	if err != nil {
		return "", nil, nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", nil, nil, fmt.Errorf("archive request returned HTTP %d", response.StatusCode)
	}
	root, err := os.MkdirTemp("", "repospect-snapshot-")
	if err != nil {
		return "", nil, nil, err
	}
	cleanup := func() { os.RemoveAll(root) }
	fail := func(err error) (string, []string, func(), error) {
		cleanup()
		return "", nil, nil, err
	}
	spool, err := os.OpenFile(filepath.Join(root, "archive.zip"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fail(err)
	}
	defer spool.Close()
	n, err := io.Copy(spool, io.LimitReader(response.Body, maxArchive+1))
	if err != nil {
		return fail(err)
	}
	if n > maxArchive {
		return fail(fmt.Errorf("compressed archive exceeds %d MiB; clone shallowly and scan the local directory instead", maxArchive>>20))
	}
	archive, err := zip.NewReader(spool, n)
	if err != nil {
		return fail(err)
	}
	tree := filepath.Join(root, "tree")
	if err := os.Mkdir(tree, 0700); err != nil {
		return fail(err)
	}
	notes, err := extract(ctx, archive, tree)
	if err != nil {
		return fail(err)
	}
	return tree, notes, cleanup, nil
}
func extract(ctx context.Context, archive *zip.Reader, root string) ([]string, error) {
	notes := []string{}
	var total uint64
	files := 0
	seen := map[string]bool{}
	prefix := ""
	for _, entry := range archive.File {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := entry.Name
		if strings.Contains(name, "\\") || strings.HasPrefix(name, "/") || path.Clean(name) != strings.TrimSuffix(name, "/") {
			return nil, fmt.Errorf("unsafe archive path")
		}
		parts := strings.SplitN(name, "/", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("archive must have one root directory")
		}
		if prefix == "" {
			prefix = parts[0]
		}
		if parts[0] != prefix {
			return nil, fmt.Errorf("multiple archive roots")
		}
		relative := parts[1]
		if relative == "" {
			continue
		}
		if strings.Contains(relative, ":") || strings.Count(relative, "/") > 40 {
			return nil, fmt.Errorf("unsafe or excessively deep archive path")
		}
		for _, part := range strings.Split(relative, "/") {
			if part == ".." || part == ".git" {
				return nil, fmt.Errorf("forbidden archive path")
			}
		}

		dest := filepath.Join(root, filepath.FromSlash(relative))
		rel, err := filepath.Rel(root, dest)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("archive path escapes destination")
		}
		key := strings.ToLower(filepath.Clean(dest))
		if seen[key] {
			return nil, fmt.Errorf("duplicate archive path")
		}
		seen[key] = true
		if entry.Mode()&os.ModeSymlink != 0 || (!entry.Mode().IsRegular() && !entry.FileInfo().IsDir()) {
			notes = append(notes, "Skipped archive link or special file: "+relative)
			continue
		}
		if entry.FileInfo().IsDir() {
			if err := os.MkdirAll(dest, 0700); err != nil {
				return nil, err
			}
			continue
		}
		if entry.UncompressedSize64 > maxMember {
			notes = append(notes, "Skipped archive member above size limit: "+relative)
			continue
		}
		if files >= maxEntries {
			notes = append(notes, fmt.Sprintf("Archive file limit (%d) reached; remaining entries not extracted", maxEntries))
			return notes, nil
		}
		if total+entry.UncompressedSize64 > maxExpanded {
			notes = append(notes, "Expanded archive size limit reached; remaining entries not extracted")
			return notes, nil
		}
		total += entry.UncompressedSize64
		files++
		if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
			return nil, err
		}
		input, err := entry.Open()
		if err != nil {
			return nil, err
		}
		output, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			input.Close()
			return nil, err
		}
		n, copyErr := io.Copy(output, io.LimitReader(input, maxMember+1))
		input.Close()
		closeErr := output.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if n > maxMember {
			return nil, fmt.Errorf("archive member overflow")
		}
	}
	return notes, nil
}
