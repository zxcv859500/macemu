package job

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

var (
	ErrArchiveDigestMismatch = errors.New("job archive: source digest mismatch")
	ErrArchiveUnsafeEntry    = errors.New("job archive: unsafe or unsupported entry")
	ErrArchiveSizeLimit      = errors.New("job archive: size limit exceeded")
	ErrArchiveSourceChanged  = errors.New("job archive: source changed while being read")
	ErrArchiveCollision      = errors.New("job archive: duplicate or conflicting path")
	ErrArchiveTrailingData   = errors.New("job archive: non-zero or trailing data after tar end marker")
)

// ArchiveResult describes the verified archive bytes and files extracted to a private directory.
type ArchiveResult struct {
	SHA256        string
	ArchiveBytes  int64
	ExpandedBytes int64
	FileBytes     int64
	Files         int
	Directories   int
	Symlinks      int
	Hardlinks     int
}

type archiveLink struct {
	name   string
	target string
}

type archiveEntryKind uint8

const (
	archiveDirectory archiveEntryKind = iota + 1
	archiveRegular
	archiveSymlink
	archiveHardlink
)

// ExtractSourceArchive verifies the request's archive digest and extracts a bounded tar or
// single-member gzip-compressed tar into a new private directory. It rejects special files,
// path traversal, links that escape the extraction root, and all partial-output publication.
// Existing destinations are never replaced.
func ExtractSourceArchive(ctx context.Context, archiveRoot, destination string, spec Spec, policy Policy) (result ArchiveResult, err error) {
	if ctx == nil {
		return ArchiveResult{}, errors.New("job archive: context is required")
	}
	if err := spec.Validate(policy); err != nil {
		return ArchiveResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return ArchiveResult{}, err
	}

	sourceRoot, err := openPrivateDirectory(archiveRoot)
	if err != nil {
		return ArchiveResult{}, fmt.Errorf("job archive: open private source directory: %w", err)
	}
	defer sourceRoot.Close()

	archiveName := filepath.FromSlash(spec.Source.Archive)
	info, err := sourceRoot.Lstat(archiveName)
	if err != nil {
		return ArchiveResult{}, fmt.Errorf("job archive: stat source archive: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return ArchiveResult{}, errors.New("job archive: source archive must be a regular file, not a symlink")
	}
	if err := ValidateArchiveSize(info.Size(), policy); err != nil {
		return ArchiveResult{}, err
	}
	archiveFile, err := sourceRoot.Open(archiveName)
	if err != nil {
		return ArchiveResult{}, fmt.Errorf("job archive: open source archive: %w", err)
	}
	defer archiveFile.Close()
	openedInfo, err := archiveFile.Stat()
	if err != nil {
		return ArchiveResult{}, fmt.Errorf("job archive: inspect opened source archive: %w", err)
	}
	if !openedInfo.Mode().IsRegular() || openedInfo.Size() != info.Size() {
		return ArchiveResult{}, ErrArchiveSourceChanged
	}

	destinationAbs, err := filepath.Abs(destination)
	if err != nil {
		return ArchiveResult{}, fmt.Errorf("job archive: resolve destination: %w", err)
	}
	if filepath.Clean(destinationAbs) != destinationAbs {
		return ArchiveResult{}, errors.New("job archive: destination must be a clean absolute path")
	}
	destinationBase := filepath.Base(destinationAbs)
	if destinationBase == "." || destinationBase == string(filepath.Separator) || destinationBase == "" {
		return ArchiveResult{}, errors.New("job archive: destination must name a new directory")
	}
	destinationParent := filepath.Dir(destinationAbs)
	parentRoot, err := openPrivateDirectory(destinationParent)
	if err != nil {
		return ArchiveResult{}, fmt.Errorf("job archive: open private destination parent: %w", err)
	}
	defer parentRoot.Close()
	if _, err := parentRoot.Lstat(destinationBase); err == nil {
		return ArchiveResult{}, fmt.Errorf("job archive: destination already exists: %w", fs.ErrExist)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return ArchiveResult{}, fmt.Errorf("job archive: inspect destination: %w", err)
	}
	if err := parentRoot.Mkdir(destinationBase, 0o700); err != nil {
		return ArchiveResult{}, fmt.Errorf("job archive: create private destination: %w", err)
	}
	outputRoot, err := parentRoot.OpenRoot(destinationBase)
	if err != nil {
		_ = parentRoot.RemoveAll(destinationBase)
		return ArchiveResult{}, fmt.Errorf("job archive: open private destination: %w", err)
	}
	published := false
	defer func() {
		_ = outputRoot.Close()
		if !published {
			_ = parentRoot.RemoveAll(destinationBase)
		}
	}()

	result, err = extractTar(ctx, archiveFile, info.Size(), outputRoot, spec.Source.SHA256, policy)
	if err != nil {
		return ArchiveResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return ArchiveResult{}, err
	}
	finalInfo, err := archiveFile.Stat()
	if err != nil {
		return ArchiveResult{}, fmt.Errorf("job archive: restat source archive: %w", err)
	}
	if finalInfo.Size() != info.Size() || !finalInfo.ModTime().Equal(openedInfo.ModTime()) {
		return ArchiveResult{}, ErrArchiveSourceChanged
	}
	published = true
	return result, nil
}

func openPrivateDirectory(name string) (*os.Root, error) {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return nil, errors.New("directory path must be absolute and clean")
	}
	info, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, errors.New("directory must be a real directory, not a symlink")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("directory permissions %04o are not private", info.Mode().Perm())
	}
	return os.OpenRoot(name)
}

func extractTar(ctx context.Context, archiveFile *os.File, archiveSize int64, outputRoot *os.Root, expectedSHA256 string, policy Policy) (ArchiveResult, error) {
	if !validSHA256(expectedSHA256) {
		return ArchiveResult{}, errors.New("job archive: expected SHA-256 must contain 64 hexadecimal characters")
	}
	contentHash := sha256.New()
	raw := &exactSizeReader{reader: contextReader{ctx: ctx, reader: archiveFile}, expected: archiveSize}
	buffered := bufio.NewReader(io.TeeReader(raw, contentHash))
	var decoded io.Reader = buffered
	var gzipReader *gzip.Reader
	magic, peekErr := buffered.Peek(2)
	if peekErr != nil && !errors.Is(peekErr, io.EOF) {
		return ArchiveResult{}, fmt.Errorf("job archive: inspect archive format: %w", peekErr)
	}
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		var err error
		gzipReader, err = gzip.NewReader(buffered)
		if err != nil {
			return ArchiveResult{}, fmt.Errorf("job archive: open gzip stream: %w", err)
		}
		gzipReader.Multistream(false)
		decoded = gzipReader
	}
	bounded := &boundedArchiveReader{reader: contextReader{ctx: ctx, reader: decoded}, limit: policy.MaxExpandedBytes}
	reader := tar.NewReader(bounded)
	entries := make(map[string]archiveEntryKind)
	regularFiles := make(map[string]struct{})
	var symlinks []archiveLink
	var hardlinks []archiveLink
	result := ArchiveResult{ArchiveBytes: archiveSize}
	for {
		if err := ctx.Err(); err != nil {
			return ArchiveResult{}, err
		}
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ArchiveResult{}, fmt.Errorf("job archive: read tar entry: %w", err)
		}
		if result.Files+result.Directories+len(symlinks)+len(hardlinks) >= policy.MaxArchiveEntries {
			return ArchiveResult{}, fmt.Errorf("%w: more than %d entries", ErrArchiveSizeLimit, policy.MaxArchiveEntries)
		}
		name, err := normalizeTarPath(header.Name, header.Typeflag == tar.TypeDir)
		if err != nil {
			return ArchiveResult{}, fmt.Errorf("%w: %q: %v", ErrArchiveUnsafeEntry, header.Name, err)
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if header.Size != 0 {
				return ArchiveResult{}, fmt.Errorf("%w: directory %q has a body", ErrArchiveUnsafeEntry, name)
			}
			if previous, ok := entries[name]; ok && previous != archiveDirectory {
				return ArchiveResult{}, fmt.Errorf("%w: %q changes entry type", ErrArchiveCollision, name)
			}
			entries[name] = archiveDirectory
			if name != "." {
				if err := outputRoot.MkdirAll(filepath.FromSlash(name), 0o700); err != nil {
					return ArchiveResult{}, fmt.Errorf("job archive: create directory %q: %w", name, err)
				}
			}
			result.Directories++
		case tar.TypeReg, tar.TypeRegA:
			if name == "." || header.Size < 0 {
				return ArchiveResult{}, fmt.Errorf("%w: invalid regular file %q", ErrArchiveUnsafeEntry, name)
			}
			if err := reserveArchivePath(entries, name, archiveRegular); err != nil {
				return ArchiveResult{}, err
			}
			if header.Size > policy.MaxExpandedBytes-result.FileBytes {
				return ArchiveResult{}, fmt.Errorf("%w: file payloads exceed %d bytes", ErrArchiveSizeLimit, policy.MaxExpandedBytes)
			}
			parent := path.Dir(name)
			if parent != "." {
				if err := outputRoot.MkdirAll(filepath.FromSlash(parent), 0o700); err != nil {
					return ArchiveResult{}, fmt.Errorf("job archive: create parent for %q: %w", name, err)
				}
			}
			mode := fs.FileMode(0o600)
			if header.Mode&0o111 != 0 {
				mode = 0o700
			}
			file, err := outputRoot.OpenFile(filepath.FromSlash(name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return ArchiveResult{}, fmt.Errorf("job archive: create file %q: %w", name, err)
			}
			copied, copyErr := io.CopyN(file, reader, header.Size)
			closeErr := file.Close()
			if copyErr != nil {
				return ArchiveResult{}, fmt.Errorf("job archive: write file %q: %w", name, copyErr)
			}
			if closeErr != nil {
				return ArchiveResult{}, fmt.Errorf("job archive: close file %q: %w", name, closeErr)
			}
			if copied != header.Size {
				return ArchiveResult{}, fmt.Errorf("job archive: short file body for %q", name)
			}
			regularFiles[name] = struct{}{}
			result.Files++
			result.FileBytes += copied
		case tar.TypeSymlink:
			if name == "." || header.Size != 0 {
				return ArchiveResult{}, fmt.Errorf("%w: invalid symlink %q", ErrArchiveUnsafeEntry, name)
			}
			if err := reserveArchivePath(entries, name, archiveSymlink); err != nil {
				return ArchiveResult{}, err
			}
			target, err := validateSymlinkTarget(name, header.Linkname)
			if err != nil {
				return ArchiveResult{}, fmt.Errorf("%w: symlink %q: %v", ErrArchiveUnsafeEntry, name, err)
			}
			symlinks = append(symlinks, archiveLink{name: name, target: target})
		case tar.TypeLink:
			if name == "." || header.Size != 0 {
				return ArchiveResult{}, fmt.Errorf("%w: invalid hardlink %q", ErrArchiveUnsafeEntry, name)
			}
			if err := reserveArchivePath(entries, name, archiveHardlink); err != nil {
				return ArchiveResult{}, err
			}
			target, err := normalizeTarPath(header.Linkname, false)
			if err != nil || target == "." {
				return ArchiveResult{}, fmt.Errorf("%w: hardlink %q has unsafe target %q", ErrArchiveUnsafeEntry, name, header.Linkname)
			}
			hardlinks = append(hardlinks, archiveLink{name: name, target: target})
		default:
			return ArchiveResult{}, fmt.Errorf("%w: tar entry %q has unsupported type %d", ErrArchiveUnsafeEntry, name, header.Typeflag)
		}
	}

	for _, link := range symlinks {
		prefix := link.name + "/"
		for name := range entries {
			if strings.HasPrefix(name, prefix) {
				return ArchiveResult{}, fmt.Errorf("%w: symlink %q is an ancestor of archive entry %q", ErrArchiveUnsafeEntry, link.name, name)
			}
		}
	}
	for _, link := range hardlinks {
		if _, ok := regularFiles[link.target]; !ok {
			return ArchiveResult{}, fmt.Errorf("%w: hardlink %q does not name a regular archive file", ErrArchiveUnsafeEntry, link.name)
		}
		if parent := path.Dir(link.name); parent != "." {
			if err := outputRoot.MkdirAll(filepath.FromSlash(parent), 0o700); err != nil {
				return ArchiveResult{}, fmt.Errorf("job archive: create hardlink parent %q: %w", parent, err)
			}
		}
		if err := outputRoot.Link(filepath.FromSlash(link.target), filepath.FromSlash(link.name)); err != nil {
			return ArchiveResult{}, fmt.Errorf("job archive: create hardlink %q: %w", link.name, err)
		}
		result.Hardlinks++
	}
	for _, link := range symlinks {
		if parent := path.Dir(link.name); parent != "." {
			if err := outputRoot.MkdirAll(filepath.FromSlash(parent), 0o700); err != nil {
				return ArchiveResult{}, fmt.Errorf("job archive: create symlink parent %q: %w", parent, err)
			}
		}
		if err := outputRoot.Symlink(link.target, filepath.FromSlash(link.name)); err != nil {
			return ArchiveResult{}, fmt.Errorf("job archive: create symlink %q: %w", link.name, err)
		}
		result.Symlinks++
	}

	trailing := zeroCheckingWriter{}
	if _, err := io.Copy(trailing, bounded); err != nil {
		return ArchiveResult{}, fmt.Errorf("job archive: finish tar stream: %w", err)
	}
	if gzipReader != nil {
		if _, err := buffered.Peek(1); err == nil {
			return ArchiveResult{}, ErrArchiveTrailingData
		} else if !errors.Is(err, io.EOF) {
			return ArchiveResult{}, fmt.Errorf("job archive: check compressed stream trailer: %w", err)
		}
		if err := gzipReader.Close(); err != nil {
			return ArchiveResult{}, fmt.Errorf("job archive: close gzip stream: %w", err)
		}
	}
	if raw.count != archiveSize {
		return ArchiveResult{}, ErrArchiveSourceChanged
	}
	actualDigest := hex.EncodeToString(contentHash.Sum(nil))
	if !strings.EqualFold(actualDigest, expectedSHA256) {
		return ArchiveResult{}, fmt.Errorf("%w: expected %s, got %s", ErrArchiveDigestMismatch, strings.ToLower(expectedSHA256), actualDigest)
	}
	result.SHA256 = actualDigest
	result.ExpandedBytes = bounded.count
	return result, nil
}

func reserveArchivePath(entries map[string]archiveEntryKind, name string, kind archiveEntryKind) error {
	if previous, ok := entries[name]; ok {
		return fmt.Errorf("%w: %q already exists as entry type %d", ErrArchiveCollision, name, previous)
	}
	entries[name] = kind
	return nil
}

func normalizeTarPath(name string, directory bool) (string, error) {
	if strings.ContainsAny(name, "\\\x00\r\n") || path.IsAbs(name) {
		return "", errors.New("absolute or platform-ambiguous path")
	}
	for _, component := range strings.Split(name, "/") {
		if component == ".." {
			return "", errors.New("parent traversal component")
		}
	}
	if directory {
		name = strings.TrimRight(name, "/")
	}
	clean := path.Clean(name)
	if clean == "." && directory {
		return ".", nil
	}
	if !fs.ValidPath(clean) || clean == "." {
		return "", errors.New("empty or invalid relative path")
	}
	return clean, nil
}

func validateSymlinkTarget(name, target string) (string, error) {
	if target == "" || strings.ContainsAny(target, "\\\x00\r\n") || path.IsAbs(target) {
		return "", errors.New("target must be a non-empty relative path")
	}
	resolved := path.Clean(path.Join(path.Dir(name), target))
	if resolved == ".." || strings.HasPrefix(resolved, "../") || path.IsAbs(resolved) {
		return "", errors.New("target escapes extraction root")
	}
	return target, nil
}

type exactSizeReader struct {
	reader   io.Reader
	expected int64
	count    int64
}

func (r *exactSizeReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.count >= r.expected {
		var extra [1]byte
		n, err := r.reader.Read(extra[:])
		if n > 0 {
			return 0, ErrArchiveSourceChanged
		}
		return 0, err
	}
	if int64(len(p)) > r.expected-r.count {
		p = p[:r.expected-r.count]
	}
	n, err := r.reader.Read(p)
	r.count += int64(n)
	return n, err
}

type boundedArchiveReader struct {
	reader io.Reader
	limit  int64
	count  int64
}

func (r *boundedArchiveReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.count >= r.limit {
		var extra [1]byte
		n, err := r.reader.Read(extra[:])
		if n > 0 {
			return 0, ErrArchiveSizeLimit
		}
		return 0, err
	}
	if int64(len(p)) > r.limit-r.count {
		p = p[:r.limit-r.count]
	}
	n, err := r.reader.Read(p)
	r.count += int64(n)
	return n, err
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

type zeroCheckingWriter struct{}

func (zeroCheckingWriter) Write(p []byte) (int, error) {
	for _, value := range p {
		if value != 0 {
			return 0, ErrArchiveTrailingData
		}
	}
	return len(p), nil
}
