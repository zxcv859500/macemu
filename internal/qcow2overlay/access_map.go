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
	ImageStoreDir               string
	ImageID                     string
	ProfilePath                 string
	ProfilePaths                []string
	UnmappedRangeLogPaths       []string
	UnmappedRangeReadAheadBytes uint64
	BaseManifestPath            string
	OutputManifestName          string
	OutputBlobName              string
	OutputDir                   string
	RunDir                      string
	QEMUImg                     string
	LibraryPath                 string
}

// AccessMapResult identifies the private files and verified source lineage
// produced from one access profile.
type AccessMapResult struct {
	ManifestPath                string                        `json:"manifest_path"`
	SourceRootSHA256            string                        `json:"source_root_sha256"`
	AccessProfileSHA256         string                        `json:"access_profile_sha256"`
	UnmappedRangeReadAheadBytes uint64                        `json:"unmapped_range_read_ahead_bytes,omitempty"`
	Stats                       rangebacked.ProfileBuildStats `json:"stats"`
}

const maxUnmappedRangeReadAheadBytes uint64 = 64 << 20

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
	unmappedDigests, err := mergeUnmappedRangeLogs(&profile, request.UnmappedRangeLogPaths, request.UnmappedRangeReadAheadBytes)
	if err != nil {
		return result, err
	}
	if len(unmappedDigests) != 0 || request.UnmappedRangeReadAheadBytes != 0 {
		profileSHA256 = digestAccessProfileWithUnmappedRanges(profileSHA256, unmappedDigests, request.UnmappedRangeReadAheadBytes)
	}
	manifest, err := imagemanifest.LoadPrivate(request.ImageStoreDir, request.ImageID)
	if err != nil {
		return result, fmt.Errorf("QCOW2 access-map builder: load source image manifest: %w", err)
	}
	if manifest.Root.StorageDescriptorPath == nil || manifest.Root.Format != "qcow2" || manifest.Root.SHA256 == nil {
		return result, errors.New("QCOW2 access-map builder: source must be a hashed striped QCOW2 root")
	}
	imageDir := filepath.Join(request.ImageStoreDir, request.ImageID)
	var rootVirtualBytes int64
	var sourceRootSHA256 string
	var baseMap *rangebacked.Manifest
	if request.BaseManifestPath != "" {
		if !filepath.IsAbs(request.BaseManifestPath) || filepath.Clean(request.BaseManifestPath) != request.BaseManifestPath {
			return result, errors.New("QCOW2 access-map builder: incremental base map path must be absolute and clean")
		}
		base, err := rangebacked.InspectManifest(request.BaseManifestPath, rangebacked.Options{CacheBytes: 64 << 20})
		if err != nil {
			return result, fmt.Errorf("QCOW2 access-map builder: inspect incremental base map: %w", err)
		}
		if !strings.EqualFold(base.SourceRootSHA256, *manifest.Root.SHA256) {
			return result, errors.New("QCOW2 access-map builder: incremental base map belongs to a different source root")
		}
		if base.BlockBytes != profile.BlockSizeBytes || base.SizeBytes > uint64(^uint64(0)>>1) {
			return result, errors.New("QCOW2 access-map builder: incremental base map has incompatible disk geometry")
		}
		if _, err := imagemanifest.VerifyAuxAndRestoreConfig(ctx, imageDir, manifest); err != nil {
			return result, fmt.Errorf("QCOW2 access-map builder: verify source tuple metadata: %w", err)
		}
		rootVirtualBytes = int64(base.SizeBytes)
		sourceRootSHA256 = *manifest.Root.SHA256
		baseMap = &base
		if err := subtractMappedBlocks(&profile, base); err != nil {
			return result, err
		}
	} else {
		verification, err := imagemanifest.VerifyFiles(ctx, imageDir, manifest)
		if err != nil {
			return result, fmt.Errorf("QCOW2 access-map builder: verify source image tuple: %w", err)
		}
		rootVirtualBytes = verification.RootVirtualBytes
		sourceRootSHA256 = verification.RootSHA256
	}
	if profile.LogicalSizeBytes != uint64(rootVirtualBytes) {
		return result, fmt.Errorf("QCOW2 access-map builder: profile describes %d bytes, source guest disk has %d", profile.LogicalSizeBytes, rootVirtualBytes)
	}
	mapName := request.OutputManifestName
	if mapName == "" {
		mapName = "root-access.map.json"
	}
	blobName := request.OutputBlobName
	if blobName == "" {
		blobName = "root-access.data"
	}
	if filepath.Base(mapName) != mapName || mapName == "." || mapName == ".." || filepath.Base(blobName) != blobName || blobName == "." || blobName == ".." {
		return result, errors.New("QCOW2 access-map builder: output names must be simple filenames")
	}
	mapPath := filepath.Join(request.OutputDir, mapName)
	blobPath := filepath.Join(request.OutputDir, blobName)
	if request.BaseManifestPath != "" && (mapPath == request.BaseManifestPath || blobPath == request.BaseManifestPath || mapName == filepath.Base(request.BaseManifestPath)) {
		return result, errors.New("QCOW2 access-map builder: incremental output must preserve its base map")
	}
	if baseMap != nil {
		for _, extent := range baseMap.Extents {
			if extent.LocalPath == blobName {
				return result, errors.New("QCOW2 access-map builder: incremental data filename is already referenced by the base map")
			}
		}
	}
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
		filepath.Join(base.socketDir, "b.sock"), rootVirtualBytes,
	)
	if err != nil {
		return result, fmt.Errorf("QCOW2 access-map builder: open raw guest-disk source: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, reader.close()) }()
	profileMap, stats, err := rangebacked.BuildFromAccessProfile(ctx, profile, reader.proxy, rangebacked.ProfileBuildOptions{
		LocalDir: request.OutputDir, BlobName: blobName,
	})
	if err != nil {
		return result, fmt.Errorf("QCOW2 access-map builder: materialize observed ranges: %w", err)
	}
	profileMap.SourceRootSHA256 = sourceRootSHA256
	profileMap.AccessProfileSHA256 = profileSHA256
	if baseMap != nil {
		profileMap, err = mergeAccessMapManifests(
			*baseMap, profileMap, sourceRootSHA256, profileSHA256, filepath.Dir(request.BaseManifestPath),
		)
		if err != nil {
			_ = os.Remove(blobPath)
			return result, fmt.Errorf("QCOW2 access-map builder: extend base map: %w", err)
		}
	}
	validated, err := rangebacked.New(profileMap, rangebacked.Options{
		LocalDir: request.OutputDir, CacheBytes: 64 << 20,
	})
	if err != nil {
		_ = os.Remove(blobPath)
		return result, fmt.Errorf("QCOW2 access-map builder: validate merged map: %w", err)
	}
	if err := validated.Close(); err != nil {
		_ = os.Remove(blobPath)
		return result, fmt.Errorf("QCOW2 access-map builder: close validated merged map: %w", err)
	}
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
	if _, err := rangebacked.InspectManifest(mapPath, rangebacked.Options{CacheBytes: 64 << 20}); err != nil {
		_ = os.Remove(mapPath)
		_ = os.Remove(blobPath)
		return result, fmt.Errorf("QCOW2 access-map builder: validate published map: %w", err)
	}
	return AccessMapResult{
		ManifestPath: mapPath, SourceRootSHA256: sourceRootSHA256,
		AccessProfileSHA256: profileSHA256, UnmappedRangeReadAheadBytes: request.UnmappedRangeReadAheadBytes, Stats: stats,
	}, nil
}

func subtractMappedBlocks(profile *stripenbd.AccessProfileSnapshot, base rangebacked.Manifest) error {
	if profile == nil || base.BlockBytes != profile.BlockSizeBytes || base.SizeBytes != profile.LogicalSizeBytes || profile.BlockSizeBytes != 4096 {
		return errors.New("QCOW2 access-map builder: access profile and base map geometry differ")
	}
	for _, extent := range base.Extents {
		first := extent.LogicalOffset / profile.BlockSizeBytes
		count := extent.Length / profile.BlockSizeBytes
		for block := first; block < first+count; block++ {
			profile.ReadBlocks4K[block/8] &^= byte(1 << (block % 8))
		}
	}
	return nil
}

func mergeAccessMapManifests(base, delta rangebacked.Manifest, sourceRootSHA256, deltaProfileSHA256, baseManifestDir string) (rangebacked.Manifest, error) {
	if base.SchemaVersion != delta.SchemaVersion || base.SizeBytes != delta.SizeBytes || base.BlockBytes != delta.BlockBytes ||
		!strings.EqualFold(base.SourceRootSHA256, sourceRootSHA256) || !strings.EqualFold(delta.SourceRootSHA256, sourceRootSHA256) ||
		!filepath.IsAbs(baseManifestDir) || filepath.Clean(baseManifestDir) != baseManifestDir {
		return rangebacked.Manifest{}, errors.New("base and delta map identities do not match")
	}
	merged := base
	baseExtents := append([]rangebacked.Extent(nil), base.Extents...)
	deltaExtents := append([]rangebacked.Extent(nil), delta.Extents...)
	localRoots := append([]rangebacked.LocalRoot(nil), base.LocalRoots...)
	rootPaths := make(map[string]string, len(base.LocalRoots)+len(delta.LocalRoots)+1)
	for _, root := range append(append([]rangebacked.LocalRoot(nil), base.LocalRoots...), delta.LocalRoots...) {
		if !filepath.IsAbs(root.Path) || filepath.Clean(root.Path) != root.Path {
			return rangebacked.Manifest{}, errors.New("base or delta map has an invalid local root")
		}
		if existing, ok := rootPaths[root.ID]; ok {
			if existing != root.Path {
				return rangebacked.Manifest{}, errors.New("base and delta maps reuse a local-root ID for different directories")
			}
			continue
		}
		rootPaths[root.ID] = root.Path
		if !containsLocalRoot(localRoots, root.ID) {
			localRoots = append(localRoots, root)
		}
	}
	if len(localRoots) > 64 {
		return rangebacked.Manifest{}, errors.New("base and delta maps exceed the supported local-root count")
	}
	baseDefaultID := ""
	for index := range baseExtents {
		extent := &baseExtents[index]
		if extent.LocalPath == "" || extent.LocalRootID != "" {
			continue
		}
		if baseDefaultID == "" {
			baseDefaultID = uniqueLocalRootID("base-map", rootPaths)
			rootPaths[baseDefaultID] = baseManifestDir
			localRoots = append(localRoots, rangebacked.LocalRoot{ID: baseDefaultID, Path: baseManifestDir})
		}
		extent.LocalRootID = baseDefaultID
	}
	merged.LocalRoots = localRoots
	merged.Extents = append(baseExtents, deltaExtents...)
	sort.Slice(merged.Extents, func(i, j int) bool { return merged.Extents[i].LogicalOffset < merged.Extents[j].LogicalOffset })
	var end uint64
	for index, extent := range merged.Extents {
		if index > 0 && extent.LogicalOffset < end {
			return rangebacked.Manifest{}, errors.New("base and delta maps contain overlapping guest ranges")
		}
		end = extent.LogicalOffset + extent.Length
	}
	digestInput := "macemu-access-map-extension-v1\n" + base.AccessProfileSHA256 + "\n" + deltaProfileSHA256 + "\n"
	digest := sha256.Sum256([]byte(digestInput))
	merged.AccessProfileSHA256 = hex.EncodeToString(digest[:])
	return merged, nil
}

func containsLocalRoot(roots []rangebacked.LocalRoot, id string) bool {
	for _, root := range roots {
		if root.ID == id {
			return true
		}
	}
	return false
}

func uniqueLocalRootID(base string, existing map[string]string) string {
	if _, ok := existing[base]; !ok {
		return base
	}
	for suffix := 1; ; suffix++ {
		candidate := fmt.Sprintf("%s-%d", base, suffix)
		if _, ok := existing[candidate]; !ok {
			return candidate
		}
	}
}

type unmappedRangeRecord struct {
	OffsetBytes uint64 `json:"offset_bytes"`
	LengthBytes uint64 `json:"length_bytes"`
}

// mergeUnmappedRangeLogs supplements successful NBD reads with the exact
// ranges rejected by strict range-backed reads. Failed NBD requests are not
// present in the ordinary access bitmap, so these diagnostics are required
// to make the next strict map iteration converge.
func mergeUnmappedRangeLogs(profile *stripenbd.AccessProfileSnapshot, paths []string, readAheadBytes uint64) ([]string, error) {
	if profile == nil || profile.BlockSizeBytes != 4096 || profile.LogicalSizeBytes == 0 {
		return nil, errors.New("QCOW2 access-map builder: unmapped ranges require a 4 KiB guest-LBA profile")
	}
	if readAheadBytes > maxUnmappedRangeReadAheadBytes {
		return nil, fmt.Errorf("QCOW2 access-map builder: unmapped-range read-ahead exceeds %d bytes", maxUnmappedRangeReadAheadBytes)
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
			start := record.OffsetBytes
			if readAheadBytes > start {
				start = 0
			} else {
				start -= readAheadBytes
			}
			end := record.OffsetBytes + record.LengthBytes
			if readAheadBytes > profile.LogicalSizeBytes-end {
				end = profile.LogicalSizeBytes
			} else {
				end += readAheadBytes
			}
			firstBlock := start / profile.BlockSizeBytes
			lastBlock := (end - 1) / profile.BlockSizeBytes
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

func digestAccessProfileWithUnmappedRanges(profileSHA256 string, rangeDigests []string, readAheadBytes uint64) string {
	sortedDigests := append([]string(nil), rangeDigests...)
	sort.Strings(sortedDigests)
	digestInput := fmt.Sprintf("macemu-access-profile-unmapped-ranges-v1\n%s\nread-ahead-bytes=%d\n%s\n", profileSHA256, readAheadBytes, strings.Join(sortedDigests, "\n"))
	digest := sha256.Sum256([]byte(digestInput))
	return hex.EncodeToString(digest[:])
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
