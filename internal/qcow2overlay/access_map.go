package qcow2overlay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/stripenbd"
)

// AccessMapRequest materializes the guest-LBA ranges recorded by one run from
// the matching immutable QCOW2 root. OutputDir must be a mode-0700 directory
// on the filesystem that should hold the compact source map.
type AccessMapRequest struct {
	ImageStoreDir         string
	ImageID               string
	ProfilePath           string
	ProfilePaths          []string
	UnmappedRangeLogPaths []string
	OutputDir             string
	RunDir                string
	QEMUImg               string
	LibraryPath           string
}

// AccessMapResult identifies the private files and verified source lineage
// produced from one access profile.
type AccessMapResult struct {
	ManifestPath        string                        `json:"manifest_path"`
	SourceRootSHA256    string                        `json:"source_root_sha256"`
	AccessProfileSHA256 string                        `json:"access_profile_sha256"`
	Stats               rangebacked.ProfileBuildStats `json:"stats"`
}

// BuildAccessMap reads only observed guest LBAs from the immutable QCOW2
// image, then writes a local range-backed map. The source QCOW2 remains intact;
// callers must qualify a later boot from the generated map before replacing it.
func BuildAccessMap(ctx context.Context, request AccessMapRequest) (result AccessMapResult, retErr error) {
	if ctx == nil || !filepath.IsAbs(request.ImageStoreDir) ||
		!filepath.IsAbs(request.OutputDir) || !filepath.IsAbs(request.RunDir) || !filepath.IsAbs(request.QEMUImg) {
		return result, errors.New("QCOW2 access-map builder: absolute image, output, run, and qemu-img paths are required")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if err := validateLibraryPath(request.LibraryPath); err != nil {
		return result, fmt.Errorf("QCOW2 access-map builder: %w", err)
	}
	if err := requirePrivateDirectory(request.RunDir); err != nil {
		return result, fmt.Errorf("QCOW2 access-map builder: run directory: %w", err)
	}
	if err := requireExecutable(request.QEMUImg); err != nil {
		return result, fmt.Errorf("QCOW2 access-map builder: %w", err)
	}
	profile, profileSHA256, err := readAndMergeAccessProfiles(request.ProfilePath, request.ProfilePaths)
	if err != nil {
		return result, err
	}
	unmappedDigests, err := mergeUnmappedRangeLogs(&profile, request.UnmappedRangeLogPaths)
	if err != nil {
		return result, err
	}
	if len(unmappedDigests) != 0 {
		sort.Strings(unmappedDigests)
		digestInput := "macemu-access-profile-unmapped-ranges-v1\n" + profileSHA256 + "\n" + strings.Join(unmappedDigests, "\n") + "\n"
		digest := sha256.Sum256([]byte(digestInput))
		profileSHA256 = hex.EncodeToString(digest[:])
	}
	manifest, err := imagemanifest.LoadPrivate(request.ImageStoreDir, request.ImageID)
	if err != nil {
		return result, fmt.Errorf("QCOW2 access-map builder: load source image manifest: %w", err)
	}
	if manifest.Root.StorageDescriptorPath == nil || manifest.Root.Format != "qcow2" || manifest.Root.SHA256 == nil {
		return result, errors.New("QCOW2 access-map builder: source must be a hashed striped QCOW2 root")
	}
	imageDir := filepath.Join(request.ImageStoreDir, request.ImageID)
	verification, err := imagemanifest.VerifyFiles(ctx, imageDir, manifest)
	if err != nil {
		return result, fmt.Errorf("QCOW2 access-map builder: verify source image tuple: %w", err)
	}
	if profile.LogicalSizeBytes != uint64(verification.RootVirtualBytes) {
		return result, fmt.Errorf("QCOW2 access-map builder: profile describes %d bytes, source guest disk has %d", profile.LogicalSizeBytes, verification.RootVirtualBytes)
	}
	mapPath := filepath.Join(request.OutputDir, "root-access.map.json")
	blobPath := filepath.Join(request.OutputDir, "root-access.data")
	for _, path := range []string{mapPath, blobPath} {
		if _, err := os.Lstat(path); err == nil {
			return result, fmt.Errorf("QCOW2 access-map builder: output already exists: %s", filepath.Base(path))
		} else if !errors.Is(err, os.ErrNotExist) {
			return result, fmt.Errorf("QCOW2 access-map builder: inspect output: %w", err)
		}
	}
	descriptorPath := filepath.Join(imageDir, filepath.FromSlash(*manifest.Root.StorageDescriptorPath))
	base, err := openStripedBaseEndpoint(descriptorPath)
	if err != nil {
		return result, fmt.Errorf("QCOW2 access-map builder: open immutable QCOW2 source: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, base.close()) }()
	reader, err := startDecodedRawEndpoint(
		request.QEMUImg, request.RunDir, request.LibraryPath,
		filepath.Join(base.socketDir, "b.sock"), verification.RootVirtualBytes,
	)
	if err != nil {
		return result, fmt.Errorf("QCOW2 access-map builder: open raw guest-disk source: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, reader.close()) }()
	profileMap, stats, err := rangebacked.BuildFromAccessProfile(ctx, profile, reader.proxy, rangebacked.ProfileBuildOptions{
		LocalDir: request.OutputDir, BlobName: "root-access.data",
	})
	if err != nil {
		return result, fmt.Errorf("QCOW2 access-map builder: materialize observed ranges: %w", err)
	}
	profileMap.SourceRootSHA256 = verification.RootSHA256
	profileMap.AccessProfileSHA256 = profileSHA256
	encoded, err := json.MarshalIndent(profileMap, "", "  ")
	if err != nil {
		_ = os.Remove(blobPath)
		return result, fmt.Errorf("QCOW2 access-map builder: encode map manifest: %w", err)
	}
	encoded = append(encoded, '\n')
	if err := writePrivateFileExclusive(mapPath, encoded); err != nil {
		_ = os.Remove(blobPath)
		return result, fmt.Errorf("QCOW2 access-map builder: publish map manifest: %w", err)
	}
	if err := syncDirectory(request.OutputDir); err != nil {
		_ = os.Remove(mapPath)
		_ = os.Remove(blobPath)
		return result, fmt.Errorf("QCOW2 access-map builder: sync output directory: %w", err)
	}
	return AccessMapResult{
		ManifestPath: mapPath, SourceRootSHA256: verification.RootSHA256,
		AccessProfileSHA256: profileSHA256, Stats: stats,
	}, nil
}

type unmappedRangeRecord struct {
	OffsetBytes uint64 `json:"offset_bytes"`
	LengthBytes uint64 `json:"length_bytes"`
}

// mergeUnmappedRangeLogs supplements successful NBD reads with the exact
// ranges rejected by strict range-backed reads. Failed NBD requests are not
// present in the ordinary access bitmap, so these diagnostics are required
// to make the next strict map iteration converge.
func mergeUnmappedRangeLogs(profile *stripenbd.AccessProfileSnapshot, paths []string) ([]string, error) {
	if profile == nil || profile.BlockSizeBytes != 4096 || profile.LogicalSizeBytes == 0 {
		return nil, errors.New("QCOW2 access-map builder: unmapped ranges require a 4 KiB guest-LBA profile")
	}
	blockCount := (profile.LogicalSizeBytes-1)/profile.BlockSizeBytes + 1
	wantBitmapBytes := blockCount / 8
	if blockCount%8 != 0 {
		wantBitmapBytes++
	}
	if uint64(len(profile.ReadBlocks4K)) != wantBitmapBytes {
		return nil, errors.New("QCOW2 access-map builder: guest-LBA profile bitmap has an invalid size")
	}
	seenPaths := make(map[string]struct{}, len(paths))
	digests := make([]string, 0, len(paths))
	for _, path := range paths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return nil, errors.New("QCOW2 access-map builder: unmapped-range log paths must be absolute and clean")
		}
		if _, exists := seenPaths[path]; exists {
			return nil, errors.New("QCOW2 access-map builder: duplicate unmapped-range logs are not allowed")
		}
		seenPaths[path] = struct{}{}
		before, err := os.Lstat(path)
		if err != nil || before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Mode().Perm()&0o077 != 0 || before.Size() < 0 || before.Size() > 1<<20 {
			return nil, errors.New("QCOW2 access-map builder: unmapped-range log must be a private regular file no larger than 1 MiB")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("QCOW2 access-map builder: read unmapped-range log: %w", err)
		}
		opened, err := os.Stat(path)
		if err != nil || !os.SameFile(before, opened) || opened.Size() != int64(len(data)) {
			return nil, errors.New("QCOW2 access-map builder: unmapped-range log changed while reading")
		}
		digest := sha256.Sum256(data)
		digests = append(digests, hex.EncodeToString(digest[:]))
		if len(data) == 0 {
			continue
		}
		scanner := bufio.NewScanner(bytes.NewReader(data))
		scanner.Buffer(make([]byte, 0, 1024), 64<<10)
		for records := 0; scanner.Scan(); records++ {
			if records >= 256 {
				return nil, errors.New("QCOW2 access-map builder: unmapped-range log exceeds 256 records")
			}
			line := scanner.Bytes()
			if len(line) == 0 {
				return nil, errors.New("QCOW2 access-map builder: unmapped-range log contains an empty record")
			}
			decoder := json.NewDecoder(bytes.NewReader(line))
			decoder.DisallowUnknownFields()
			var record unmappedRangeRecord
			if err := decoder.Decode(&record); err != nil {
				return nil, fmt.Errorf("QCOW2 access-map builder: decode unmapped-range record: %w", err)
			}
			var trailing any
			if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
				return nil, errors.New("QCOW2 access-map builder: unmapped-range record has trailing JSON data")
			}
			if record.LengthBytes == 0 || record.OffsetBytes >= profile.LogicalSizeBytes || record.LengthBytes > profile.LogicalSizeBytes-record.OffsetBytes {
				return nil, errors.New("QCOW2 access-map builder: unmapped range is empty or outside the guest disk")
			}
			if profile.ReadRequests == ^uint64(0) || record.LengthBytes > ^uint64(0)-profile.ReadBytes {
				return nil, errors.New("QCOW2 access-map builder: unmapped-range counters overflow")
			}
			profile.ReadRequests++
			profile.ReadBytes += record.LengthBytes
			firstBlock := record.OffsetBytes / profile.BlockSizeBytes
			lastBlock := (record.OffsetBytes + record.LengthBytes - 1) / profile.BlockSizeBytes
			for block := firstBlock; block <= lastBlock; block++ {
				profile.ReadBlocks4K[block/8] |= byte(1 << (block % 8))
			}
		}
		if err := scanner.Err(); err != nil {
			return nil, fmt.Errorf("QCOW2 access-map builder: scan unmapped-range log: %w", err)
		}
	}
	return digests, nil
}

func readAndMergeAccessProfiles(primary string, additional []string) (stripenbd.AccessProfileSnapshot, string, error) {
	paths := make([]string, 0, len(additional)+1)
	if primary != "" {
		paths = append(paths, primary)
	}
	paths = append(paths, additional...)
	if len(paths) == 0 {
		return stripenbd.AccessProfileSnapshot{}, "", errors.New("QCOW2 access-map builder: at least one guest-LBA access profile is required")
	}
	type profileFile struct {
		digest  string
		profile stripenbd.AccessProfileSnapshot
	}
	files := make([]profileFile, 0, len(paths))
	seen := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return stripenbd.AccessProfileSnapshot{}, "", errors.New("QCOW2 access-map builder: profile paths must be absolute and clean")
		}
		data, profile, err := readAccessProfile(path)
		if err != nil {
			return stripenbd.AccessProfileSnapshot{}, "", err
		}
		digest := sha256.Sum256(data)
		digestHex := hex.EncodeToString(digest[:])
		if _, exists := seen[digestHex]; exists {
			return stripenbd.AccessProfileSnapshot{}, "", errors.New("QCOW2 access-map builder: duplicate access profiles are not allowed")
		}
		seen[digestHex] = struct{}{}
		files = append(files, profileFile{digest: digestHex, profile: profile})
	}
	merged := files[0].profile
	merged.ReadBlocks4K = append([]byte(nil), merged.ReadBlocks4K...)
	digests := make([]string, 0, len(files))
	for _, file := range files {
		profile := file.profile
		if profile.SchemaVersion != merged.SchemaVersion || profile.AddressSpace != "guest_disk_bytes" ||
			profile.LogicalSizeBytes != merged.LogicalSizeBytes || profile.BlockSizeBytes != merged.BlockSizeBytes ||
			len(profile.ReadBlocks4K) != len(merged.ReadBlocks4K) {
			return stripenbd.AccessProfileSnapshot{}, "", errors.New("QCOW2 access-map builder: profiles describe incompatible guest disks")
		}
		digests = append(digests, file.digest)
		if len(files) != 1 {
			for index, value := range profile.ReadBlocks4K {
				merged.ReadBlocks4K[index] |= value
			}
		}
	}
	sort.Strings(digests)
	digestInput := "macemu-guest-lba-profile-union-v1\n" + strings.Join(digests, "\n") + "\n"
	digest := sha256.Sum256([]byte(digestInput))
	return merged, hex.EncodeToString(digest[:]), nil
}

func readAccessProfile(path string) ([]byte, stripenbd.AccessProfileSnapshot, error) {
	before, err := os.Lstat(path)
	if err != nil || before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Mode().Perm()&0o077 != 0 ||
		before.Size() <= 0 || before.Size() > 64<<20 {
		return nil, stripenbd.AccessProfileSnapshot{}, errors.New("QCOW2 access-map builder: profile must be a private regular file no larger than 64 MiB")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, stripenbd.AccessProfileSnapshot{}, fmt.Errorf("QCOW2 access-map builder: read profile: %w", err)
	}
	opened, err := os.Stat(path)
	if err != nil || !os.SameFile(before, opened) || opened.Size() != int64(len(data)) {
		return nil, stripenbd.AccessProfileSnapshot{}, errors.New("QCOW2 access-map builder: profile changed while reading")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var profile stripenbd.AccessProfileSnapshot
	if err := decoder.Decode(&profile); err != nil {
		return nil, stripenbd.AccessProfileSnapshot{}, fmt.Errorf("QCOW2 access-map builder: decode profile: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, stripenbd.AccessProfileSnapshot{}, errors.New("QCOW2 access-map builder: profile has trailing JSON data")
	}
	return data, profile, nil
}

func writePrivateFileExclusive(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := file.Sync(); err != nil {
		return errors.Join(err, file.Close())
	}
	return file.Close()
}
