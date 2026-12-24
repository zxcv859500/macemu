package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/rangebacked"
)

type imageDeriveRangeMapArgs struct {
	imageStore string
	parentID   string
	newID      string
	rangeMap   string
}

type imageDeriveRangeMapResponse struct {
	SchemaVersion int    `json:"schema_version"`
	Operation     string `json:"operation"`
	Status        string `json:"operation_status"`
	ImageID       string `json:"image_id,omitempty"`
	ParentImageID string `json:"parent_image_id,omitempty"`
	MapSHA256     string `json:"range_map_sha256,omitempty"`
	MapBytes      int64  `json:"range_map_bytes,omitempty"`
	LinkedFiles   int    `json:"linked_files,omitempty"`
	Error         string `json:"error,omitempty"`
}

// runImageDeriveRangeMapCLI creates a new, unverified image tuple whose local
// range-backed payloads are hard links to the validated source files. It
// rebinds the source map to the new private directory and never materializes
// the logical root disk.
func runImageDeriveRangeMapCLI(ctx context.Context, args []string, stdout io.Writer) int {
	response := imageDeriveRangeMapResponse{SchemaVersion: cliSchemaVersion, Operation: "image_derive_range_map", Status: "failed"}
	fail := func(err error, code int) int {
		response.Error = err.Error()
		_ = json.NewEncoder(stdout).Encode(response)
		return code
	}
	parsed, err := parseImageDeriveRangeMapArgs(args)
	if err != nil {
		return fail(err, 2)
	}
	response.ImageID = parsed.newID
	response.ParentImageID = parsed.parentID
	if ctx == nil {
		return fail(errors.New("nil derive-image context"), 2)
	}
	if err := ctx.Err(); err != nil {
		return fail(err, 4)
	}
	if info, err := os.Lstat(parsed.imageStore); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return fail(errors.New("image store must be an existing private directory"), 2)
	}
	parent, err := imagemanifest.LoadPrivate(parsed.imageStore, parsed.parentID)
	if err != nil {
		return fail(fmt.Errorf("load parent image tuple: %w", err), 4)
	}
	if parent.Root.RangeBackedManifestPath == nil || parent.Root.SHA256 == nil {
		return fail(errors.New("parent image must have a range-backed root and source digest"), 4)
	}
	parentDir := filepath.Join(parsed.imageStore, parsed.parentID)
	parentFiles, err := imagemanifest.VerifyFiles(ctx, parentDir, parent)
	if err != nil {
		return fail(fmt.Errorf("verify parent image tuple: %w", err), 4)
	}
	inputMap, err := rangebacked.InspectManifest(parsed.rangeMap, rangebacked.Options{CacheBytes: 64 << 20})
	if err != nil {
		return fail(fmt.Errorf("validate candidate range map: %w", err), 4)
	}
	if !strings.EqualFold(inputMap.SourceRootSHA256, *parent.Root.SHA256) {
		return fail(errors.New("candidate range map is pinned to a different root source"), 4)
	}
	if parentFiles.RootVirtualBytes <= 0 || inputMap.SizeBytes != uint64(parentFiles.RootVirtualBytes) {
		return fail(errors.New("candidate range map logical size differs from the verified parent root"), 4)
	}
	if err := ctx.Err(); err != nil {
		return fail(err, 4)
	}
	finalDir := filepath.Join(parsed.imageStore, parsed.newID)
	if _, err := os.Lstat(finalDir); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return fail(errors.New("new image ID already exists"), 4)
		}
		return fail(fmt.Errorf("inspect new image ID: %w", err), 4)
	}
	stageDir, err := os.MkdirTemp(parsed.imageStore, ".macemu-derived-image-")
	if err != nil {
		return fail(fmt.Errorf("create private image staging directory: %w", err), 4)
	}
	defer os.RemoveAll(stageDir)
	if err := os.Chmod(stageDir, 0o700); err != nil {
		return fail(fmt.Errorf("secure private image staging directory: %w", err), 4)
	}
	linked := 0
	for _, rel := range tupleFilePaths(parent) {
		if err := linkPrivateFile(parentDir, stageDir, rel); err != nil {
			return fail(fmt.Errorf("hard-link parent tuple file %q: %w", rel, err), 4)
		}
		linked++
	}
	localRoots, err := deriveMapLocalRoots(&inputMap, parsed.rangeMap, stageDir, finalDir)
	if err != nil {
		return fail(fmt.Errorf("rebind local range-map files: %w", err), 4)
	}
	linked += localRoots
	mapPath := filepath.Join(stageDir, "range-map.json.zst")
	mapDigest, mapBytes, err := writeCompressedRangeMap(ctx, mapPath, inputMap)
	if err != nil {
		return fail(fmt.Errorf("write derived range map: %w", err), 4)
	}
	mapRel := "range-map.json.zst"
	derived := parent
	derived.ImageID = parsed.newID
	derived.Status = "unverified"
	derived.Qualification = nil
	derived.Root.RangeBackedManifestPath = &mapRel
	derived.Root.RangeBackedManifestSHA256 = &mapDigest
	manifestBytes, err := derived.Encode()
	if err != nil {
		return fail(fmt.Errorf("encode derived image tuple: %w", err), 4)
	}
	if err := writePrivateFile(filepath.Join(stageDir, "manifest.json"), manifestBytes); err != nil {
		return fail(fmt.Errorf("write derived image tuple: %w", err), 4)
	}
	if err := syncPrivateDir(stageDir); err != nil {
		return fail(fmt.Errorf("sync derived image tuple: %w", err), 4)
	}
	if err := os.Rename(stageDir, finalDir); err != nil {
		return fail(fmt.Errorf("publish derived image tuple: %w", err), 4)
	}
	verifiedManifest, err := imagemanifest.LoadPrivate(parsed.imageStore, parsed.newID)
	if err != nil {
		_ = os.RemoveAll(finalDir)
		return fail(fmt.Errorf("verify published image tuple: %w", err), 4)
	}
	if _, err := imagemanifest.VerifyFiles(ctx, finalDir, verifiedManifest); err != nil {
		_ = os.RemoveAll(finalDir)
		return fail(fmt.Errorf("verify published image files and range map: %w", err), 4)
	}
	response.Status = "succeeded"
	response.MapSHA256 = mapDigest
	response.MapBytes = mapBytes
	response.LinkedFiles = linked
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		return 2
	}
	return 0
}

func parseImageDeriveRangeMapArgs(args []string) (imageDeriveRangeMapArgs, error) {
	var parsed imageDeriveRangeMapArgs
	if len(args) < 4 || args[0] != "image" || args[1] != "derive-range-map" {
		return parsed, errors.New("usage: macemu image derive-range-map --image-store PRIVATE_STORE --parent-image-id ID --new-image-id ID --range-map PRIVATE_MAP --json")
	}
	seen := make(map[string]bool)
	jsonRequested := false
	for i := 2; i < len(args); i++ {
		flag := args[i]
		if flag == "--json" {
			if jsonRequested {
				return parsed, errors.New("--json may be provided only once")
			}
			jsonRequested = true
			continue
		}
		if i+1 >= len(args) || args[i+1] == "" || seen[flag] {
			return parsed, fmt.Errorf("%s must be provided exactly once with a value", flag)
		}
		seen[flag] = true
		switch flag {
		case "--image-store":
			parsed.imageStore = args[i+1]
		case "--parent-image-id":
			parsed.parentID = args[i+1]
		case "--new-image-id":
			parsed.newID = args[i+1]
		case "--range-map":
			parsed.rangeMap = args[i+1]
		default:
			return parsed, fmt.Errorf("unsupported argument %q", flag)
		}
		i++
	}
	if !jsonRequested {
		return parsed, errors.New("--json is required")
	}
	if parsed.imageStore == "" || parsed.parentID == "" || parsed.newID == "" || parsed.rangeMap == "" {
		return parsed, errors.New("--image-store, --parent-image-id, --new-image-id, and --range-map are required")
	}
	if parsed.parentID == parsed.newID {
		return parsed, errors.New("new image ID must differ from parent image ID")
	}
	for name, path := range map[string]string{"--image-store": parsed.imageStore, "--range-map": parsed.rangeMap} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\r\n") {
			return parsed, fmt.Errorf("%s must be an absolute clean path", name)
		}
	}
	return parsed, nil
}

func tupleFilePaths(manifest imagemanifest.Manifest) []string {
	paths := []string{manifest.Root.Path, manifest.Aux.Path}
	if manifest.Root.StorageDescriptorPath != nil {
		paths = append(paths, *manifest.Root.StorageDescriptorPath)
	}
	if manifest.RestoreConfig != nil {
		paths = append(paths, manifest.RestoreConfig.Path)
	}
	return paths
}

func deriveMapLocalRoots(manifest *rangebacked.Manifest, inputPath, stageDir, finalDir string) (int, error) {
	rootPaths := make(map[string]string, len(manifest.LocalRoots)+1)
	usedFiles := make(map[string]map[string]struct{})
	for _, root := range manifest.LocalRoots {
		rootPaths[root.ID] = root.Path
		usedFiles[root.ID] = make(map[string]struct{})
	}
	defaultRootID := "derived-default"
	for rootPaths[defaultRootID] != "" {
		defaultRootID += "-x"
	}
	rootPaths[defaultRootID] = filepath.Dir(inputPath)
	usedFiles[defaultRootID] = make(map[string]struct{})
	defaultUsed := false
	for i := range manifest.Extents {
		extent := &manifest.Extents[i]
		if extent.LocalPath == "" {
			continue
		}
		id := extent.LocalRootID
		if id == "" {
			id = defaultRootID
			extent.LocalRootID = id
			defaultUsed = true
		}
		if rootPaths[id] == "" {
			return 0, fmt.Errorf("extent references unknown local root %q", id)
		}
		usedFiles[id][extent.LocalPath] = struct{}{}
	}
	for i := range manifest.Sources {
		member := manifest.Sources[i].Deflate
		if member == nil {
			continue
		}
		id := member.IndexRootID
		if id == "" {
			id = defaultRootID
			member.IndexRootID = id
			defaultUsed = true
		}
		if rootPaths[id] == "" {
			return 0, fmt.Errorf("Deflate index references unknown local root %q", id)
		}
		usedFiles[id][member.IndexPath] = struct{}{}
	}
	if defaultUsed {
		manifest.LocalRoots = append(manifest.LocalRoots, rangebacked.LocalRoot{ID: defaultRootID, Path: rootPaths[defaultRootID]})
	}
	linked := 0
	for i := range manifest.LocalRoots {
		root := &manifest.LocalRoots[i]
		original := rootPaths[root.ID]
		stageRoot := filepath.Join(stageDir, "local", root.ID)
		finalRoot := filepath.Join(finalDir, "local", root.ID)
		if err := os.MkdirAll(stageRoot, 0o700); err != nil {
			return linked, err
		}
		root.Path = finalRoot
		for name := range usedFiles[root.ID] {
			if err := linkPrivateFile(original, stageRoot, name); err != nil {
				return linked, fmt.Errorf("%s/%s: %w", root.ID, name, err)
			}
			linked++
		}
	}
	return linked, nil
}

func linkPrivateFile(sourceRoot, destinationRoot, name string) error {
	if name == "" || filepath.IsAbs(name) || filepath.Clean(name) != name || strings.HasPrefix(name, ".."+string(filepath.Separator)) || name == ".." || strings.ContainsRune(name, '\\') {
		return errors.New("unsafe private file path")
	}
	rootInfo, err := os.Lstat(sourceRoot)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 || rootInfo.Mode().Perm()&0o077 != 0 {
		return errors.New("source root must be a private directory")
	}
	components := strings.Split(name, string(filepath.Separator))
	current := sourceRoot
	for _, component := range components[:len(components)-1] {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			return errors.New("source path contains a non-private or unsafe directory")
		}
	}
	source := filepath.Join(sourceRoot, name)
	destination := filepath.Join(destinationRoot, name)
	info, err := os.Lstat(source)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("source must be a private regular file")
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return err
	}
	return os.Link(source, destination)
}

func writeCompressedRangeMap(ctx context.Context, path string, manifest rangebacked.Manifest) (string, int64, error) {
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", 0, err
	}
	encoded = append(encoded, '\n')
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", 0, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(path)
		}
	}()
	hash := sha256.New()
	writer, err := zstd.NewWriter(io.MultiWriter(file, hash), zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.SpeedFastest))
	if err != nil {
		_ = file.Close()
		return "", 0, err
	}
	_, writeErr := writer.Write(encoded)
	closeErr := writer.Close()
	syncErr := file.Sync()
	fileErr := file.Close()
	if err := errors.Join(writeErr, closeErr, syncErr, fileErr); err != nil {
		return "", 0, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", 0, err
	}
	committed = true
	return hex.EncodeToString(hash.Sum(nil)), info.Size(), nil
}

func writePrivateFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	return errors.Join(writeErr, syncErr, closeErr)
}

func syncPrivateDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
