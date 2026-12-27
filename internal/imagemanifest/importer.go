package imagemanifest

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
	"syscall"

	"github.com/zxcv859500/macemu/internal/auxnormalize"
	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/storage"
	"github.com/zxcv859500/macemu/internal/stripenbd"
)

const (
	maxRestoreRootBytes          = int64(256) << 30
	maxMachineIdentifierFileSize = 1 << 20
	maxRestoreConfigBytes        = int64(64) << 20
	// Range-backed import growth includes the normalized 32 MiB AUX payload,
	// machine identifier, and final manifest. The restore config, range map,
	// indexes, and original AUX are moved on the same filesystem and are already
	// allocated before tuple import begins.
	rangeBackedImportMetadataBudget = uint64(36 << 20)
	importCopyChunk                 = 1 << 20
)

// ErrImageFormatAmbiguous is returned when the aux bytes do not match a supported layout.
var ErrImageFormatAmbiguous = errors.New("IMAGE_FORMAT_AMBIGUOUS")

// ImportRequest identifies a private reims-restore output and metadata that can be
// stated without qualifying the resulting image for execution.
type ImportRequest struct {
	RestoreOutputDir string
	ImageStoreDir    string
	// StorageMonitor is optional and must monitor the filesystem containing ImageStoreDir.
	StorageMonitor *storage.Monitor
	// ConsumeRestoreOutput moves root and aux files into the immutable tuple when both
	// directories share a filesystem. Successful imports consume these source files; ordinary
	// failures roll them back. Cross-filesystem moves fall back to sparse/copy imports.
	ConsumeRestoreOutput bool
	// RangeBackedManifestPath names a source map relative to RestoreOutputDir. It is
	// accepted only with ConsumeRestoreOutput so the mapped sparse root and Deflate
	// indexes can move into the tuple without materializing the remote source ranges.
	RangeBackedManifestPath string
	// ReusablePackedManifestPath optionally names an immutable packed map whose local
	// frames match the restore map. Matching frames are verified and hard-linked.
	ReusablePackedManifestPath string
	// DeriveRangeBackedBaseImageBudget replaces a generic monitor reservation with
	// the measured local pack allocation plus bounded tuple metadata. It is for the
	// orchestrated range-backed restore path; standalone callers retain their
	// explicitly configured storage bound.
	DeriveRangeBackedBaseImageBudget bool
	ImageID                          string
	SourceURI                        *string
	UsageReviewRef                   *string
	GuestVersion                     string
	GuestBuild                       *string
}

// ImportResult identifies a create-only image tuple. The tuple remains unverified;
// this operation does not prove that a source IPSW produced these files.
type ImportResult struct {
	Directory    string
	ManifestPath string
	Manifest     Manifest
	LocalPack    *rangebacked.LocalPackStats `json:"local_pack,omitempty"`
}

// ImportRestoreOutput imports fixed output names from the pinned restore adapter,
// preserves the original aux image, and writes a separately validated normalized aux
// image. Range-backed local extents are verified and packed before their uncompressed
// root is replaced by a sparse identity anchor. The importer records output hashes and
// the ECID found in machine-identifier.bin, but does not claim an IPSW digest-to-output
// link or image qualification.
func ImportRestoreOutput(ctx context.Context, request ImportRequest) (result ImportResult, retErr error) {
	if ctx == nil {
		return ImportResult{}, errors.New("image importer: nil context")
	}
	if err := ctx.Err(); err != nil {
		return ImportResult{}, err
	}
	if !filepath.IsAbs(request.RestoreOutputDir) || !filepath.IsAbs(request.ImageStoreDir) ||
		!validIdentifier(request.ImageID, maxImageIDBytes) {
		return ImportResult{}, errors.New("image importer: restore output and image store paths must be absolute and image ID path-safe")
	}
	if strings.TrimSpace(request.GuestVersion) == "" ||
		(request.GuestBuild != nil && strings.TrimSpace(*request.GuestBuild) == "") {
		return ImportResult{}, errors.New("image importer: guest version is required and guest build must be non-empty or null")
	}
	sourceDir, err := filepath.Abs(request.RestoreOutputDir)
	if err != nil {
		return ImportResult{}, fmt.Errorf("image importer: resolve restore output: %w", err)
	}
	storeDir, err := filepath.Abs(request.ImageStoreDir)
	if err != nil {
		return ImportResult{}, fmt.Errorf("image importer: resolve image store: %w", err)
	}
	if pathsOverlap(sourceDir, storeDir) {
		return ImportResult{}, errors.New("image importer: restore output and private image store must not overlap")
	}
	if request.StorageMonitor != nil && filepath.Clean(request.StorageMonitor.Directory()) != filepath.Clean(storeDir) {
		return ImportResult{}, errors.New("image importer: storage monitor directory must match the private image store directory")
	}
	if request.ReusablePackedManifestPath != "" {
		if request.RangeBackedManifestPath == "" || !filepath.IsAbs(request.ReusablePackedManifestPath) ||
			filepath.Clean(request.ReusablePackedManifestPath) != request.ReusablePackedManifestPath {
			return ImportResult{}, errors.New("image importer: reusable packed map requires a range-backed restore map and an absolute clean path")
		}
	}
	if request.DeriveRangeBackedBaseImageBudget && request.RangeBackedManifestPath == "" {
		return ImportResult{}, errors.New("image importer: derived range-backed storage budget requires a range-backed restore map")
	}
	if err := requirePrivateDirectory(sourceDir); err != nil {
		return ImportResult{}, fmt.Errorf("image importer: %w", err)
	}
	source, err := os.OpenRoot(sourceDir)
	if err != nil {
		return ImportResult{}, fmt.Errorf("image importer: open restore output: %w", err)
	}
	defer source.Close()

	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		return ImportResult{}, fmt.Errorf("image importer: create private image store: %w", err)
	}
	if err := requirePrivateDirectory(storeDir); err != nil {
		return ImportResult{}, fmt.Errorf("image importer: %w", err)
	}
	imageDir := filepath.Join(storeDir, request.ImageID)
	if err := os.Mkdir(imageDir, 0o700); err != nil {
		return ImportResult{}, fmt.Errorf("image importer: create immutable image directory: %w", err)
	}
	committed := false
	var movedOutputs []movedRestoreOutput
	var copiedRestoreOutputs []string
	var originalRangeMap []byte
	var originalRangeMapPath string
	var generatedRangeMapPath string
	var generatedLocalPackPath string
	var generatedLocalPackDeltaPath string
	generatedOutputsOwned := false
	var rootBackupPath string
	var rootAnchorPath string
	allocationProgress := newImportAllocationProgress(request.StorageMonitor, imageDir)
	defer func() {
		if !committed {
			if rootAnchorPath != "" {
				if err := os.Remove(rootAnchorPath); err != nil && !errors.Is(err, os.ErrNotExist) {
					retErr = errors.Join(retErr, fmt.Errorf("image importer: remove sparse root anchor before rollback: %w", err))
				}
			}
			rollbackErr := rollbackRestoreOutputs(movedOutputs)
			if rollbackErr != nil {
				retErr = errors.Join(retErr, fmt.Errorf("image importer: restore consumed outputs after failed import: %w", rollbackErr))
			} else {
				if originalRangeMap != nil && originalRangeMapPath != "" {
					if _, err := os.Lstat(originalRangeMapPath); errors.Is(err, os.ErrNotExist) {
						if writeErr := os.WriteFile(originalRangeMapPath, originalRangeMap, 0o600); writeErr != nil {
							retErr = errors.Join(retErr, fmt.Errorf("image importer: restore original range map after rollback: %w", writeErr))
						}
					} else if err != nil {
						retErr = errors.Join(retErr, fmt.Errorf("image importer: inspect original range map after rollback: %w", err))
					}
				}
				if generatedOutputsOwned {
					for _, path := range []string{generatedRangeMapPath, generatedLocalPackPath, generatedLocalPackDeltaPath} {
						if path != "" {
							if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
								retErr = errors.Join(retErr, fmt.Errorf("image importer: remove generated range-backed output %q after rollback: %w", filepath.Base(path), err))
							}
						}
					}
				}
				if err := os.RemoveAll(imageDir); err != nil {
					retErr = errors.Join(retErr, fmt.Errorf("image importer: remove partial tuple: %w", err))
				}
			}
			if err := allocationProgress.completeAfterCleanup(); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("image importer: finalize storage progress after cleanup: %w", err))
			}
		}
	}()

	rootFile, rootInfo, err := openRegular(source, "disk.img", "restore root disk")
	if err != nil {
		return ImportResult{}, err
	}
	defer rootFile.Close()
	if rootInfo.Size() <= 0 || rootInfo.Size() > maxRestoreRootBytes {
		return ImportResult{}, fmt.Errorf("image importer: root disk size %d is outside (0,%d] bytes", rootInfo.Size(), maxRestoreRootBytes)
	}
	stripedRoot := hasStripedQCOW2Marker(rootFile, rootInfo.Size())
	rootFormat := ""
	var rootVirtualBytes int64
	var rootHash string
	stripedDescriptorName := ""
	if stripedRoot {
		markerSize, markerErr := readStripedQCOW2Marker(rootFile, rootInfo.Size())
		if markerErr != nil {
			return ImportResult{}, fmt.Errorf("image importer: validate striped root marker: %w", markerErr)
		}
		stripedDescriptorName = "disk.stripes.json"
		descriptorPath := filepath.Join(sourceDir, stripedDescriptorName)
		stripedStore, openErr := openStripedRoot(descriptorPath)
		if openErr != nil {
			return ImportResult{}, fmt.Errorf("image importer: open striped root descriptor: %w", openErr)
		}
		if stripedStore.Size() > uint64(maxRestoreRootBytes) {
			_ = stripedStore.Close()
			return ImportResult{}, fmt.Errorf("image importer: striped root container size %d exceeds %d bytes", stripedStore.Size(), maxRestoreRootBytes)
		}
		rootFormat, rootVirtualBytes, err = inspectRootImageReaderAt(stripedStore, int64(stripedStore.Size()))
		if err == nil && (rootFormat != "qcow2" || rootVirtualBytes != markerSize) {
			err = errors.New("striped root marker does not match a QCOW2 header and virtual size")
		}
		if err == nil {
			rootHash, _, err = hashReaderAt(ctx, stripedStore, int64(stripedStore.Size()))
		}
		closeErr := stripedStore.Close()
		if err != nil {
			return ImportResult{}, errors.Join(fmt.Errorf("image importer: inspect striped root QCOW2: %w", err), closeErr)
		}
		if closeErr != nil {
			return ImportResult{}, fmt.Errorf("image importer: close striped root store: %w", closeErr)
		}
	} else {
		rootFormat, rootVirtualBytes, err = inspectRootImage(rootFile, rootInfo.Size())
		if err != nil {
			return ImportResult{}, fmt.Errorf("image importer: inspect root disk format: %w", err)
		}
	}
	if rootVirtualBytes <= 0 || rootVirtualBytes > maxRestoreRootBytes {
		return ImportResult{}, fmt.Errorf("image importer: root virtual size %d is outside (0,%d] bytes", rootVirtualBytes, maxRestoreRootBytes)
	}
	var restoreRangeMap rangebacked.Manifest
	var rangeIndexFiles []string
	if request.RangeBackedManifestPath != "" {
		if !request.ConsumeRestoreOutput || stripedRoot || rootFormat != "raw" ||
			filepath.IsAbs(request.RangeBackedManifestPath) || filepath.Clean(request.RangeBackedManifestPath) != request.RangeBackedManifestPath ||
			filepath.Base(request.RangeBackedManifestPath) != request.RangeBackedManifestPath || strings.ContainsAny(request.RangeBackedManifestPath, "\\/\r\n") {
			return ImportResult{}, errors.New("image importer: a restore source map requires a consumed flat raw restore output and a clean map filename")
		}
		mapSourcePath := filepath.Join(sourceDir, request.RangeBackedManifestPath)
		mapInfo, mapErr := os.Lstat(mapSourcePath)
		if mapErr != nil || mapInfo.Mode()&os.ModeSymlink != 0 || !mapInfo.Mode().IsRegular() || mapInfo.Size() <= 0 || mapInfo.Size() > 64<<20 || mapInfo.Mode().Perm()&0o077 != 0 {
			return ImportResult{}, errors.New("image importer: restore source map must be a bounded private regular file")
		}
		mapBytes, readErr := os.ReadFile(mapSourcePath)
		if readErr != nil {
			return ImportResult{}, fmt.Errorf("image importer: read restore source map: %w", readErr)
		}
		if int64(len(mapBytes)) != mapInfo.Size() {
			return ImportResult{}, errors.New("image importer: restore source map changed while it was read")
		}
		parsedMap, inspectErr := rangebacked.InspectManifest(mapSourcePath, rangebacked.Options{CacheBytes: 64 << 20})
		if inspectErr != nil {
			return ImportResult{}, fmt.Errorf("image importer: validate restore source map: %w", inspectErr)
		}
		if parsedMap.SizeBytes != uint64(rootVirtualBytes) || parsedMap.SourceRootSHA256 != "" || len(parsedMap.LocalRoots) != 1 ||
			parsedMap.LocalRoots[0].ID != "restore-source" || filepath.Clean(parsedMap.LocalRoots[0].Path) != sourceDir {
			return ImportResult{}, errors.New("image importer: restore source map does not identify the flat restore root")
		}
		localRootID := parsedMap.LocalRoots[0].ID
		for index := range parsedMap.Extents {
			extent := &parsedMap.Extents[index]
			if extent.LocalPath != "" && (extent.LocalRootID != localRootID || extent.LocalPath != "disk.img") {
				return ImportResult{}, errors.New("image importer: restore source map contains an unexpected local root extent")
			}
		}
		seenIndexes := make(map[string]struct{})
		for _, source := range parsedMap.Sources {
			if source.Deflate == nil {
				continue
			}
			member := source.Deflate
			if member.IndexRootID != localRootID || filepath.Base(member.IndexPath) != member.IndexPath || strings.ContainsAny(member.IndexPath, "\\/\r\n") {
				return ImportResult{}, errors.New("image importer: restore source map contains an unexpected Deflate index path")
			}
			if _, exists := seenIndexes[member.IndexPath]; exists {
				continue
			}
			seenIndexes[member.IndexPath] = struct{}{}
			rangeIndexFiles = append(rangeIndexFiles, member.IndexPath)
		}
		originalRangeMap = mapBytes
		originalRangeMapPath = mapSourcePath
		restoreRangeMap = parsedMap
	}
	rootFilename := "disk.raw"
	if rootFormat == "qcow2" {
		rootFilename = "disk.qcow2"
	}
	if stripedRoot {
		rootFilename = "disk.img"
	}
	if request.RangeBackedManifestPath != "" && rootFilename != "disk.raw" {
		return ImportResult{}, errors.New("image importer: range-backed restore output must import as a flat raw root")
	}
	rootTarget := filepath.Join(imageDir, rootFilename)
	var localPackStats *rangebacked.LocalPackStats
	if request.RangeBackedManifestPath != "" {
		generatedRangeMapPath = filepath.Join(sourceDir, "range-map.packed.json")
		generatedLocalPackPath = filepath.Join(sourceDir, "disk.local.zst")
		generatedLocalPackDeltaPath = generatedLocalPackPath + ".delta"
		var stats rangebacked.LocalPackStats
		var packErr error
		if request.ReusablePackedManifestPath != "" {
			stats, packErr = rangebacked.ReusePackedLocalExtents(ctx,
				filepath.Join(sourceDir, request.RangeBackedManifestPath), request.ReusablePackedManifestPath,
				generatedRangeMapPath, generatedLocalPackPath)
		} else {
			stats, packErr = rangebacked.PackLocalExtents(ctx,
				filepath.Join(sourceDir, request.RangeBackedManifestPath), generatedRangeMapPath, generatedLocalPackPath, 6)
		}
		if packErr != nil {
			return ImportResult{}, fmt.Errorf("image importer: pack local restore extents: %w", packErr)
		}
		generatedOutputsOwned = true
		localPackStats = &stats
		if request.DeriveRangeBackedBaseImageBudget && request.StorageMonitor != nil {
			derivedLimit := rangeBackedImportMetadataBudget
			if !stats.PackReused {
				packAllocated, measureErr := storage.AllocatedBytes(generatedLocalPackPath)
				if measureErr != nil {
					return ImportResult{}, fmt.Errorf("image importer: measure packed local extents for storage preflight: %w", measureErr)
				}
				if packAllocated > ^uint64(0)-derivedLimit {
					return ImportResult{}, errors.New("image importer: derived range-backed storage bound overflows")
				}
				derivedLimit += packAllocated
			} else if stats.NewPackedExtents > 0 {
				deltaAllocated, measureErr := storage.AllocatedBytes(generatedLocalPackDeltaPath)
				if measureErr != nil {
					return ImportResult{}, fmt.Errorf("image importer: measure new local-pack delta for storage preflight: %w", measureErr)
				}
				if deltaAllocated > ^uint64(0)-derivedLimit {
					return ImportResult{}, errors.New("image importer: derived range-backed storage bound overflows")
				}
				derivedLimit += deltaAllocated
			}
			if _, limitErr := request.StorageMonitor.SetUnstartedLimit(storage.ComponentBaseImageData, derivedLimit); limitErr != nil {
				return ImportResult{}, fmt.Errorf("image importer: preflight measured range-backed storage: %w", limitErr)
			}
		}
		restoreRangeMap, err = rangebacked.InspectManifest(generatedRangeMapPath, rangebacked.Options{CacheBytes: 64 << 20})
		if err != nil {
			return ImportResult{}, fmt.Errorf("image importer: inspect packed restore map: %w", err)
		}
		for _, localRoot := range restoreRangeMap.LocalRoots {
			if filepath.Clean(localRoot.Path) != sourceDir {
				return ImportResult{}, errors.New("image importer: packed restore map contains a local root outside restore output")
			}
		}
		if rootInfo.Size() != int64(restoreRangeMap.SizeBytes) {
			return ImportResult{}, errors.New("image importer: range-backed root file length differs from mapped virtual size")
		}
		rootBackupPath = filepath.Join(imageDir, ".disk.raw.restore-source")
		movedRoot, moveErr := moveRestoreOutput(sourceDir, "disk.img", rootBackupPath, rootInfo, true, &movedOutputs)
		if moveErr != nil {
			return ImportResult{}, fmt.Errorf("image importer: retain root for rollback: %w", moveErr)
		}
		if !movedRoot {
			// Keep a cross-filesystem raw root only in the temporary restore area.
			// The durable tuple gets a sparse identity anchor and a verified local
			// extent pack, so copying the whole virtual disk would add no value.
			rootBackupPath = ""
		}
		rootHash, err = hashOpenedRegularFile(ctx, rootFile, rootInfo)
		if err != nil {
			return ImportResult{}, fmt.Errorf("image importer: hash original range-backed root: %w", err)
		}
		anchor, createErr := os.OpenFile(rootTarget, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if createErr == nil {
			rootAnchorPath = rootTarget
		}
		if createErr == nil {
			createErr = anchor.Truncate(rootVirtualBytes)
		}
		if createErr == nil {
			createErr = anchor.Sync()
		}
		if anchor != nil {
			createErr = errors.Join(createErr, anchor.Close())
		}
		if createErr == nil {
			createErr = os.Chmod(rootTarget, 0o400)
		}
		if createErr != nil {
			return ImportResult{}, fmt.Errorf("image importer: create sparse root identity anchor: %w", createErr)
		}
		allocationProgress.exclude(rootFilename)
	} else {
		movedRoot, moveErr := moveRestoreOutput(sourceDir, "disk.img", rootTarget, rootInfo, request.ConsumeRestoreOutput, &movedOutputs)
		if moveErr != nil {
			return ImportResult{}, fmt.Errorf("image importer: move root disk: %w", moveErr)
		}
		if movedRoot {
			allocationProgress.exclude(rootFilename)
			if !stripedRoot {
				rootHash, err = hashOpenedRegularFile(ctx, rootFile, rootInfo)
			}
			if err == nil {
				err = os.Chmod(rootTarget, 0o400)
			}
		} else {
			if stripedRoot {
				_, err = copySparseCreate(ctx, rootFile, rootInfo, rootTarget, allocationProgress.callback())
			} else {
				rootHash, err = copySparseCreate(ctx, rootFile, rootInfo, rootTarget, allocationProgress.callback())
			}
		}
		if err != nil {
			return ImportResult{}, fmt.Errorf("image importer: import root disk: %w", err)
		}
	}
	var rangeMapPath string
	var rangeMapHash string
	if request.RangeBackedManifestPath != "" {
		for _, name := range rangeIndexFiles {
			indexSource, indexInfo, openErr := openRegular(source, name, "restore Deflate index")
			if openErr != nil {
				return ImportResult{}, openErr
			}
			_ = indexSource.Close()
			indexSourcePath := filepath.Join(sourceDir, name)
			indexAllocated, allocatedErr := storage.AllocatedBytes(indexSourcePath)
			if allocatedErr != nil {
				return ImportResult{}, fmt.Errorf("image importer: measure restore Deflate index %q: %w", name, allocatedErr)
			}
			indexTarget := filepath.Join(imageDir, name)
			moved, moveErr := moveRestoreOutput(sourceDir, name, indexTarget, indexInfo, true, &movedOutputs)
			if moveErr != nil {
				return ImportResult{}, fmt.Errorf("image importer: move restore Deflate index %q: %w", name, moveErr)
			}
			if !moved {
				allocationProgress.add(indexTarget)
				if err := copyRestoreOutput(ctx, sourceDir, name, indexTarget, indexInfo, allocationProgress.callback()); err != nil {
					return ImportResult{}, fmt.Errorf("image importer: copy restore Deflate index %q: %w", name, err)
				}
				copiedRestoreOutputs = append(copiedRestoreOutputs, indexSourcePath)
			}
			if err := os.Chmod(indexTarget, 0o400); err != nil {
				return ImportResult{}, fmt.Errorf("image importer: make restore Deflate index read-only: %w", err)
			}
			if moved {
				allocationProgress.addGrowthOnly(indexTarget, indexAllocated)
			}
		}
		rangeMapPath = "range-map.json"
		rangeMapTarget := filepath.Join(imageDir, rangeMapPath)
		packSourceInfo, statErr := os.Lstat(generatedLocalPackPath)
		if statErr != nil {
			return ImportResult{}, fmt.Errorf("image importer: inspect packed local extents before move: %w", statErr)
		}
		packAllocated, allocatedErr := storage.AllocatedBytes(generatedLocalPackPath)
		if allocatedErr != nil {
			return ImportResult{}, fmt.Errorf("image importer: measure packed local extents before move: %w", allocatedErr)
		}
		packTarget := filepath.Join(imageDir, "disk.local.zst")
		moved, moveErr := moveRestoreOutput(sourceDir, filepath.Base(generatedLocalPackPath), packTarget, packSourceInfo, true, &movedOutputs)
		if moveErr != nil {
			return ImportResult{}, fmt.Errorf("image importer: move packed local extents: %w", moveErr)
		}
		if !moved {
			allocationProgress.add(packTarget)
			if err := copyRestoreOutput(ctx, sourceDir, filepath.Base(generatedLocalPackPath), packTarget, packSourceInfo, allocationProgress.callback()); err != nil {
				return ImportResult{}, fmt.Errorf("image importer: copy packed local extents: %w", err)
			}
			copiedRestoreOutputs = append(copiedRestoreOutputs, generatedLocalPackPath)
		}
		if err := os.Chmod(packTarget, 0o400); err != nil {
			return ImportResult{}, fmt.Errorf("image importer: make packed local extents read-only: %w", err)
		}
		if moved {
			if localPackStats != nil && localPackStats.PackReused {
				allocationProgress.addGrowthOnly(packTarget, packAllocated)
			} else {
				allocationProgress.add(packTarget)
			}
		}
		if localPackStats != nil && localPackStats.NewPackedExtents > 0 {
			deltaSourceInfo, deltaStatErr := os.Lstat(generatedLocalPackDeltaPath)
			if deltaStatErr != nil {
				return ImportResult{}, fmt.Errorf("image importer: inspect local-pack delta before move: %w", deltaStatErr)
			}
			deltaTarget := filepath.Join(imageDir, filepath.Base(generatedLocalPackDeltaPath))
			deltaMoved, deltaMoveErr := moveRestoreOutput(sourceDir, filepath.Base(generatedLocalPackDeltaPath), deltaTarget, deltaSourceInfo, true, &movedOutputs)
			if deltaMoveErr != nil {
				return ImportResult{}, fmt.Errorf("image importer: move local-pack delta: %w", deltaMoveErr)
			}
			if !deltaMoved {
				allocationProgress.add(deltaTarget)
				if err := copyRestoreOutput(ctx, sourceDir, filepath.Base(generatedLocalPackDeltaPath), deltaTarget, deltaSourceInfo, allocationProgress.callback()); err != nil {
					return ImportResult{}, fmt.Errorf("image importer: copy local-pack delta: %w", err)
				}
				copiedRestoreOutputs = append(copiedRestoreOutputs, generatedLocalPackDeltaPath)
			}
			if err := os.Chmod(deltaTarget, 0o400); err != nil {
				return ImportResult{}, fmt.Errorf("image importer: make local-pack delta read-only: %w", err)
			}
			if deltaMoved {
				allocationProgress.add(deltaTarget)
			}
		}
		mapSourceInfo, statErr := os.Lstat(generatedRangeMapPath)
		if statErr != nil {
			return ImportResult{}, fmt.Errorf("image importer: inspect packed range map before move: %w", statErr)
		}
		mapAllocated, allocatedErr := storage.AllocatedBytes(generatedRangeMapPath)
		if allocatedErr != nil {
			return ImportResult{}, fmt.Errorf("image importer: measure packed range map: %w", allocatedErr)
		}
		moved, moveErr = moveRestoreOutput(sourceDir, filepath.Base(generatedRangeMapPath), rangeMapTarget, mapSourceInfo, true, &movedOutputs)
		if moveErr != nil {
			return ImportResult{}, fmt.Errorf("image importer: move packed range map: %w", moveErr)
		}
		if !moved {
			allocationProgress.add(rangeMapTarget)
			if err := copyRestoreOutput(ctx, sourceDir, filepath.Base(generatedRangeMapPath), rangeMapTarget, mapSourceInfo, allocationProgress.callback()); err != nil {
				return ImportResult{}, fmt.Errorf("image importer: copy packed range map: %w", err)
			}
			copiedRestoreOutputs = append(copiedRestoreOutputs, generatedRangeMapPath)
		}
		restoreRangeMap.SourceRootSHA256 = rootHash
		for index := range restoreRangeMap.LocalRoots {
			restoreRangeMap.LocalRoots[index].Path = imageDir
		}
		for index := range restoreRangeMap.Extents {
			if restoreRangeMap.Extents[index].LocalPath != "" && restoreRangeMap.Extents[index].LocalCompressionFormat != "zstd" {
				return ImportResult{}, errors.New("image importer: packed range map contains an unpacked local extent")
			}
		}
		encodedMap, encodeErr := json.MarshalIndent(restoreRangeMap, "", "  ")
		if encodeErr != nil {
			return ImportResult{}, fmt.Errorf("image importer: encode tuple range map: %w", encodeErr)
		}
		encodedMap = append(encodedMap, '\n')
		if err := os.Chmod(rangeMapTarget, 0o600); err != nil {
			return ImportResult{}, fmt.Errorf("image importer: make packed range map writable for tuple binding: %w", err)
		}
		if err := os.WriteFile(rangeMapTarget, encodedMap, 0o600); err != nil {
			return ImportResult{}, fmt.Errorf("image importer: bind tuple range map: %w", err)
		}
		if err := os.Chmod(rangeMapTarget, 0o400); err != nil {
			return ImportResult{}, fmt.Errorf("image importer: make tuple range map read-only: %w", err)
		}
		rangeMapDigest := sha256.Sum256(encodedMap)
		rangeMapHash = hex.EncodeToString(rangeMapDigest[:])
		if _, err := rangebacked.InspectManifest(rangeMapTarget, rangebacked.Options{CacheBytes: 64 << 20}); err != nil {
			return ImportResult{}, fmt.Errorf("image importer: verify tuple range map after move: %w", err)
		}
		if moved {
			allocationProgress.addGrowthOnly(rangeMapTarget, mapAllocated)
		}
	}
	if stripedRoot {
		if err := copyStripedRootDescriptor(sourceDir, imageDir, stripedDescriptorName); err != nil {
			return ImportResult{}, fmt.Errorf("image importer: import striped root descriptor: %w", err)
		}
	}
	if err := allocationProgress.report(); err != nil {
		return ImportResult{}, fmt.Errorf("image importer: report root disk allocation: %w", err)
	}

	auxFile, auxInfo, err := openRegular(source, "aux.img", "restore aux image")
	if err != nil {
		return ImportResult{}, err
	}
	defer auxFile.Close()
	auxTarget := filepath.Join(imageDir, "aux.img")
	movedAux, err := moveRestoreOutput(sourceDir, "aux.img", auxTarget, auxInfo, request.ConsumeRestoreOutput, &movedOutputs)
	if err != nil {
		return ImportResult{}, fmt.Errorf("image importer: move original aux image: %w", err)
	}
	if movedAux {
		allocationProgress.exclude("aux.img")
		if err := os.Chmod(auxTarget, 0o400); err != nil {
			return ImportResult{}, fmt.Errorf("image importer: make original aux image read-only: %w", err)
		}
	} else if _, err := copyCreate(ctx, auxFile, auxInfo, auxTarget, allocationProgress.callback()); err != nil {
		return ImportResult{}, fmt.Errorf("image importer: preserve original aux image: %w", err)
	} else if request.ConsumeRestoreOutput {
		copiedRestoreOutputs = append(copiedRestoreOutputs, filepath.Join(sourceDir, "aux.img"))
	}
	if err := allocationProgress.report(); err != nil {
		return ImportResult{}, fmt.Errorf("image importer: report aux allocation: %w", err)
	}
	storedAux, storedAuxInfo, err := openPathRegular(filepath.Join(imageDir, "aux.img"), "preserved aux image")
	if err != nil {
		return ImportResult{}, err
	}
	trimmedPath := filepath.Join(imageDir, "aux.img.trimmed")
	trimmedFile, err := os.OpenFile(trimmedPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = storedAux.Close()
		return ImportResult{}, fmt.Errorf("image importer: create normalized aux image: %w", err)
	}
	auxResult, normalizeErr := auxnormalize.NormalizeSparse(ctx, storedAux, storedAuxInfo.Size(), trimmedFile)
	if normalizeErr == nil {
		if err := allocationProgress.report(); err != nil {
			normalizeErr = fmt.Errorf("report normalized aux allocation: %w", err)
		}
	}
	closeStoredErr := storedAux.Close()
	if normalizeErr != nil {
		_ = trimmedFile.Close()
		if errors.Is(normalizeErr, auxnormalize.ErrUnsupportedLayout) {
			return ImportResult{}, fmt.Errorf("image importer: %w: %w", ErrImageFormatAmbiguous, normalizeErr)
		}
		return ImportResult{}, fmt.Errorf("image importer: normalize aux image: %w", normalizeErr)
	}
	if closeStoredErr != nil {
		_ = trimmedFile.Close()
		return ImportResult{}, fmt.Errorf("image importer: close preserved aux image: %w", closeStoredErr)
	}
	if err := trimmedFile.Sync(); err != nil {
		_ = trimmedFile.Close()
		return ImportResult{}, fmt.Errorf("image importer: sync normalized aux image: %w", err)
	}
	if err := trimmedFile.Close(); err != nil {
		return ImportResult{}, fmt.Errorf("image importer: close normalized aux image: %w", err)
	}
	if err := os.Chmod(trimmedPath, 0o400); err != nil {
		return ImportResult{}, fmt.Errorf("image importer: make normalized aux image read-only: %w", err)
	}
	if err := os.Chmod(filepath.Join(imageDir, "aux.img"), 0o400); err != nil {
		return ImportResult{}, fmt.Errorf("image importer: make original aux image read-only: %w", err)
	}

	identifierFile, identifierInfo, err := openRegular(source, "machine-identifier.bin", "machine identifier")
	if err != nil {
		return ImportResult{}, err
	}
	identifierBytes, readErr := io.ReadAll(io.LimitReader(identifierFile, maxMachineIdentifierFileSize+1))
	closeIdentifierErr := identifierFile.Close()
	if readErr != nil {
		return ImportResult{}, fmt.Errorf("image importer: read machine identifier: %w", readErr)
	}
	if closeIdentifierErr != nil {
		return ImportResult{}, fmt.Errorf("image importer: close machine identifier: %w", closeIdentifierErr)
	}
	if identifierInfo.Size() > maxMachineIdentifierFileSize || int64(len(identifierBytes)) != identifierInfo.Size() {
		return ImportResult{}, fmt.Errorf("image importer: machine identifier size %d is invalid or changed while reading", identifierInfo.Size())
	}
	ecID, err := DecodeMachineIdentifierECID(identifierBytes)
	if err != nil {
		return ImportResult{}, err
	}
	if err := writeCreate(filepath.Join(imageDir, "machine-identifier.bin"), identifierBytes); err != nil {
		return ImportResult{}, fmt.Errorf("image importer: preserve machine identifier: %w", err)
	}
	if request.ConsumeRestoreOutput {
		copiedRestoreOutputs = append(copiedRestoreOutputs, filepath.Join(sourceDir, "machine-identifier.bin"))
	}
	if err := allocationProgress.report(); err != nil {
		return ImportResult{}, fmt.Errorf("image importer: report machine identifier allocation: %w", err)
	}

	var restoreConfig *Artifact
	if _, statErr := source.Lstat("config.cpio"); statErr == nil {
		configFile, configInfo, openErr := openRegular(source, "config.cpio", "restore config bundle")
		if openErr != nil {
			return ImportResult{}, openErr
		}
		defer configFile.Close()
		if configInfo.Size() <= 0 || configInfo.Size() > maxRestoreConfigBytes {
			return ImportResult{}, fmt.Errorf("image importer: restore config bundle size %d is outside (0,%d] bytes", configInfo.Size(), maxRestoreConfigBytes)
		}
		configHash, _, err := hashFile(ctx, configFile)
		if err != nil {
			return ImportResult{}, fmt.Errorf("image importer: hash restore config bundle: %w", err)
		}
		if _, err := configFile.Seek(0, io.SeekStart); err != nil {
			return ImportResult{}, fmt.Errorf("image importer: rewind restore config bundle: %w", err)
		}
		configTarget := filepath.Join(imageDir, "config.cpio")
		moved, err := moveRestoreOutput(sourceDir, "config.cpio", configTarget, configInfo, request.ConsumeRestoreOutput, &movedOutputs)
		if err != nil {
			return ImportResult{}, fmt.Errorf("image importer: move restore config bundle: %w", err)
		}
		if moved {
			allocationProgress.exclude("config.cpio")
		} else if _, err := copyCreate(ctx, configFile, configInfo, configTarget, allocationProgress.callback()); err != nil {
			return ImportResult{}, fmt.Errorf("image importer: import restore config bundle: %w", err)
		} else if request.ConsumeRestoreOutput {
			copiedRestoreOutputs = append(copiedRestoreOutputs, filepath.Join(sourceDir, "config.cpio"))
		}
		if err := os.Chmod(configTarget, 0o400); err != nil {
			return ImportResult{}, fmt.Errorf("image importer: make restore config bundle read-only: %w", err)
		}
		if err := allocationProgress.report(); err != nil {
			return ImportResult{}, fmt.Errorf("image importer: report restore config allocation: %w", err)
		}
		restoreConfig = &Artifact{Path: "config.cpio", Format: "cpio", SHA256: &configHash}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return ImportResult{}, fmt.Errorf("image importer: inspect restore config bundle: %w", statErr)
	}

	manifestSchema := SchemaVersion
	if stripedRoot {
		manifestSchema = StripedSchemaVersion
	}
	manifest := Manifest{
		SchemaVersion: manifestSchema,
		ImageID:       request.ImageID,
		Status:        "unverified",
		Source: Source{
			URI:            copyOptionalString(request.SourceURI),
			Digest:         nil,
			UsageReviewRef: copyOptionalString(request.UsageReviewRef),
		},
		Guest:         Guest{OS: "macos", Version: request.GuestVersion, Build: copyOptionalString(request.GuestBuild), Arch: "arm64"},
		Root:          Root{Path: rootFilename, Format: rootFormat, SHA256: &rootHash},
		RestoreConfig: restoreConfig,
		Aux: Aux{
			Path: "aux.img.trimmed", Format: "normalized-chrp-nvram", SHA256: &auxResult.NormalizedSHA256,
			SourceSHA256: &auxResult.SourceSHA256, HeaderRemovedBytes: &auxResult.HeaderRemovedBytes,
			NormalizerVersion: &auxResult.NormalizerVersion,
		},
		Machine:      Machine{ECIDDecimal: &ecID, CompatibleBackendIDs: []string{}},
		Bootstrap:    Bootstrap{SSHEnabled: nil, CredentialRef: nil, HostKeyEnrollment: nil},
		Capabilities: Capabilities{NativeToolchain: "unknown", GUISession: "unknown"},
	}
	if stripedRoot {
		descriptorPath := stripedDescriptorName
		manifest.Root.StorageDescriptorPath = &descriptorPath
	}
	if request.RangeBackedManifestPath != "" {
		manifest.Root.RangeBackedManifestPath = &rangeMapPath
		manifest.Root.RangeBackedManifestSHA256 = &rangeMapHash
	}
	manifestPath, err := writeManifestLast(imageDir, manifest)
	if err != nil {
		return ImportResult{}, err
	}
	if err := syncDirectory(imageDir); err != nil {
		return ImportResult{}, fmt.Errorf("image importer: sync image directory: %w", err)
	}
	if err := syncDirectory(storeDir); err != nil {
		return ImportResult{}, fmt.Errorf("image importer: sync private image store: %w", err)
	}
	if err := allocationProgress.complete(); err != nil {
		return ImportResult{}, fmt.Errorf("image importer: complete base image storage phase: %w", err)
	}
	if request.RangeBackedManifestPath != "" {
		if err := os.Remove(originalRangeMapPath); err != nil {
			return ImportResult{}, fmt.Errorf("image importer: remove consumed uncompressed range map: %w", err)
		}
		if rootBackupPath != "" {
			if err := os.Remove(rootBackupPath); err != nil {
				return ImportResult{}, fmt.Errorf("image importer: reclaim uncompressed restore root: %w", err)
			}
		} else if request.ConsumeRestoreOutput {
			if err := os.Remove(filepath.Join(sourceDir, "disk.img")); err != nil {
				return ImportResult{}, fmt.Errorf("image importer: remove temporary range-backed restore root: %w", err)
			}
		}
		committed = true
		for _, path := range copiedRestoreOutputs {
			_ = os.Remove(path)
		}
		return ImportResult{Directory: imageDir, ManifestPath: manifestPath, Manifest: manifest, LocalPack: localPackStats}, nil
	}
	committed = true
	return ImportResult{Directory: imageDir, ManifestPath: manifestPath, Manifest: manifest, LocalPack: localPackStats}, nil
}

type movedRestoreOutput struct {
	sourcePath string
	targetPath string
	mode       os.FileMode
}

type importAllocationProgress struct {
	monitor        *storage.Monitor
	files          []string
	excluded       map[string]struct{}
	growthBaseline map[string]uint64
}

func (p *importAllocationProgress) add(path string) {
	if p == nil || p.monitor == nil {
		return
	}
	p.files = append(p.files, path)
}

// addGrowthOnly tracks allocations added after a same-filesystem move. The moved
// file already consumed its storage before the import started; only growth while
// rebinding or rewriting it contributes to this phase's new allocation.
func (p *importAllocationProgress) addGrowthOnly(path string, baseline uint64) {
	if p == nil || p.monitor == nil {
		return
	}
	p.add(path)
	if p.growthBaseline == nil {
		p.growthBaseline = make(map[string]uint64)
	}
	p.growthBaseline[filepath.Base(path)] = baseline
}

func newImportAllocationProgress(monitor *storage.Monitor, imageDir string) *importAllocationProgress {
	if monitor == nil {
		return nil
	}
	return &importAllocationProgress{
		monitor:  monitor,
		excluded: make(map[string]struct{}),
		files: []string{
			filepath.Join(imageDir, "disk.raw"),
			filepath.Join(imageDir, "disk.qcow2"),
			filepath.Join(imageDir, "aux.img"),
			filepath.Join(imageDir, "aux.img.trimmed"),
			filepath.Join(imageDir, "machine-identifier.bin"),
			filepath.Join(imageDir, "config.cpio"),
			filepath.Join(imageDir, "manifest.json"),
		},
	}
}

func (p *importAllocationProgress) exclude(name string) {
	if p == nil || p.monitor == nil {
		return
	}
	p.excluded[filepath.Base(name)] = struct{}{}
}

func (p *importAllocationProgress) callback() func() error {
	if p == nil || p.monitor == nil {
		return nil
	}
	return p.report
}

func (p *importAllocationProgress) wrap(writer io.Writer) io.Writer {
	if p == nil || p.monitor == nil {
		return writer
	}
	return importProgressWriter{writer: writer, report: p.report}
}

func (p *importAllocationProgress) report() error {
	if p == nil || p.monitor == nil {
		return nil
	}
	allocated, err := p.measure()
	if err != nil {
		return err
	}
	_, err = p.monitor.ReportAllocated(storage.ComponentBaseImageData, allocated)
	return err
}

func (p *importAllocationProgress) complete() error {
	if p == nil || p.monitor == nil {
		return nil
	}
	allocated, err := p.measure()
	if err != nil {
		return err
	}
	_, err = p.monitor.CompletePhase(storage.ComponentBaseImageData, allocated)
	return err
}

func (p *importAllocationProgress) completeAfterCleanup() error {
	if p == nil || p.monitor == nil {
		return nil
	}
	// A failed rollback can leave a moved file in the partial tuple. Count every
	// remaining target file after cleanup so its allocation is not released.
	clear(p.excluded)
	clear(p.growthBaseline)
	allocated, err := p.measure()
	if err != nil {
		return err
	}
	_, err = p.monitor.ResetPhaseAfterCleanup(storage.ComponentBaseImageData, allocated)
	return err
}

func (p *importAllocationProgress) measure() (uint64, error) {
	var total uint64
	for _, path := range p.files {
		if _, excluded := p.excluded[filepath.Base(path)]; excluded {
			continue
		}
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return 0, fmt.Errorf("inspect image allocation %q: %w", path, err)
		}
		allocated, err := storage.AllocatedBytes(path)
		if err != nil {
			return 0, err
		}
		if baseline, ok := p.growthBaseline[filepath.Base(path)]; ok {
			if allocated > baseline {
				allocated -= baseline
			} else {
				allocated = 0
			}
		}
		if ^uint64(0)-total < allocated {
			return 0, fmt.Errorf("image allocation total overflowed")
		}
		total += allocated
	}
	return total, nil
}

type importProgressWriter struct {
	writer io.Writer
	report func() error
}

func (w importProgressWriter) Write(data []byte) (int, error) {
	n, err := w.writer.Write(data)
	if err != nil || n == 0 || w.report == nil {
		return n, err
	}
	if err := w.report(); err != nil {
		return n, err
	}
	return n, nil
}

func moveRestoreOutput(sourceDir, name, target string, expected os.FileInfo, consume bool, moved *[]movedRestoreOutput) (bool, error) {
	if !consume {
		return false, nil
	}
	sourcePath := filepath.Join(sourceDir, name)
	current, err := os.Lstat(sourcePath)
	if err != nil {
		return false, err
	}
	if current.Mode()&os.ModeSymlink != 0 || !current.Mode().IsRegular() || !os.SameFile(expected, current) {
		return false, fmt.Errorf("restore output %q changed before it could be moved", name)
	}
	if err := os.Rename(sourcePath, target); err != nil {
		if errors.Is(err, syscall.EXDEV) {
			return false, nil
		}
		return false, err
	}
	*moved = append(*moved, movedRestoreOutput{sourcePath: sourcePath, targetPath: target, mode: expected.Mode().Perm()})
	info, err := os.Lstat(target)
	if err != nil {
		return true, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || !os.SameFile(expected, info) {
		return true, fmt.Errorf("restore output %q changed during move", name)
	}
	return true, nil
}

func copyRestoreOutput(ctx context.Context, sourceDir, name, target string, expected os.FileInfo, progress func() error) error {
	if ctx == nil || name == "" || filepath.Base(name) != name || strings.ContainsAny(name, "\\/\r\n") || expected == nil {
		return errors.New("restore output copy requires a context and clean regular filename")
	}
	sourcePath := filepath.Join(sourceDir, name)
	current, err := os.Lstat(sourcePath)
	if err != nil {
		return err
	}
	if current.Mode()&os.ModeSymlink != 0 || !current.Mode().IsRegular() || !os.SameFile(expected, current) {
		return fmt.Errorf("restore output %q changed before it could be copied", name)
	}
	source, err := os.Open(sourcePath)
	if err != nil {
		return err
	}
	opened, err := source.Stat()
	if err != nil || !os.SameFile(expected, opened) || opened.Size() != expected.Size() {
		return errors.Join(errors.New("restore output changed while opening for copy"), err, source.Close())
	}
	_, copyErr := copyCreate(ctx, source, expected, target, progress)
	return errors.Join(copyErr, source.Close())
}

func rollbackRestoreOutputs(moved []movedRestoreOutput) error {
	var rollbackErr error
	for i := len(moved) - 1; i >= 0; i-- {
		output := moved[i]
		if _, err := os.Lstat(output.sourcePath); err == nil {
			rollbackErr = errors.Join(rollbackErr, fmt.Errorf("source path %q already exists", output.sourcePath))
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			rollbackErr = errors.Join(rollbackErr, fmt.Errorf("inspect source path %q: %w", output.sourcePath, err))
			continue
		}
		if err := os.Chmod(output.targetPath, output.mode); err != nil {
			rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restore permissions on %q: %w", output.targetPath, err))
			continue
		}
		if err := os.Rename(output.targetPath, output.sourcePath); err != nil {
			rollbackErr = errors.Join(rollbackErr, fmt.Errorf("move %q back to %q: %w", output.targetPath, output.sourcePath, err))
		}
	}
	return rollbackErr
}

func hashOpenedRegularFile(ctx context.Context, source *os.File, before os.FileInfo) (string, error) {
	if _, err := source.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	hash := sha256.New()
	reader := contextReader{ctx: ctx, r: io.LimitReader(source, before.Size())}
	count, err := io.CopyBuffer(hash, reader, make([]byte, importCopyChunk))
	if err != nil {
		return "", err
	}
	if count != before.Size() {
		return "", fmt.Errorf("source length changed: read %d bytes, expected %d", count, before.Size())
	}
	var one [1]byte
	if n, readErr := source.Read(one[:]); n != 0 || !errors.Is(readErr, io.EOF) {
		return "", errors.New("source file changed size while hashing")
	}
	after, err := source.Stat()
	if err != nil {
		return "", err
	}
	if !os.SameFile(before, after) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return "", errors.New("source file changed while hashing")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func copySparseCreate(ctx context.Context, source *os.File, before os.FileInfo, target string, progress func() error) (string, error) {
	if _, err := source.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	file, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	closed := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
	}()
	hash := sha256.New()
	buf := make([]byte, importCopyChunk)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, readErr := source.Read(buf)
		if n > 0 {
			if _, err := hash.Write(buf[:n]); err != nil {
				return "", err
			}
			if allZeroBytes(buf[:n]) {
				if _, err := file.Seek(int64(n), io.SeekCurrent); err != nil {
					return "", fmt.Errorf("seek over zero block: %w", err)
				}
			} else if written, err := file.Write(buf[:n]); err != nil {
				return "", err
			} else if written != n {
				return "", io.ErrShortWrite
			} else if progress != nil {
				if err := progress(); err != nil {
					return "", err
				}
			}
			total += int64(n)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return "", readErr
		}
		if n == 0 {
			return "", io.ErrNoProgress
		}
	}
	if total != before.Size() {
		return "", fmt.Errorf("source length changed: copied %d bytes, expected %d", total, before.Size())
	}
	after, err := source.Stat()
	if err != nil {
		return "", err
	}
	if !os.SameFile(before, after) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return "", errors.New("source root disk changed during copy")
	}
	if err := file.Truncate(total); err != nil {
		return "", err
	}
	if progress != nil {
		if err := progress(); err != nil {
			return "", err
		}
	}
	if err := file.Sync(); err != nil {
		return "", err
	}
	if err := file.Close(); err != nil {
		closed = true
		return "", err
	}
	closed = true
	if err := os.Chmod(target, 0o400); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func copyCreate(ctx context.Context, source *os.File, before os.FileInfo, target string, progress func() error) (string, error) {
	size := before.Size()
	if size < 0 {
		return "", errors.New("negative source size")
	}
	if _, err := source.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	file, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	reader := contextReader{ctx: ctx, r: io.LimitReader(source, size)}
	var targetWriter io.Writer = file
	if progress != nil {
		targetWriter = importProgressWriter{writer: file, report: progress}
	}
	count, copyErr := io.CopyBuffer(io.MultiWriter(targetWriter, hash), reader, make([]byte, importCopyChunk))
	if copyErr == nil && count != size {
		copyErr = fmt.Errorf("copied %d bytes, expected %d", count, size)
	}
	if copyErr == nil {
		var one [1]byte
		if n, readErr := source.Read(one[:]); n != 0 || !errors.Is(readErr, io.EOF) {
			copyErr = errors.New("source aux image changed size during copy")
		}
	}
	if copyErr == nil {
		after, statErr := source.Stat()
		if statErr != nil {
			copyErr = statErr
		} else if !os.SameFile(before, after) || after.Size() != size || !after.ModTime().Equal(before.ModTime()) {
			copyErr = errors.New("source aux image changed during copy")
		}
	}
	if copyErr == nil {
		copyErr = file.Sync()
	}
	closeErr := file.Close()
	if copyErr != nil {
		return "", copyErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	if err := os.Chmod(target, 0o400); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func writeCreate(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Chmod(path, 0o400)
}

func hasStripedQCOW2Marker(file *os.File, fileBytes int64) bool {
	if file == nil || fileBytes < 4 {
		return false
	}
	var magic [4]byte
	n, err := file.ReadAt(magic[:], 0)
	return n == len(magic) && err == nil && string(magic[:]) == "MACE"
}

// RestoreOutputUsesStripedQCOW2 reports whether disk.img has the striped-root
// marker. A malformed marker is still recognized so callers can fail closed.
func RestoreOutputUsesStripedQCOW2(restoreOutputDir string) (bool, error) {
	if !filepath.IsAbs(restoreOutputDir) || filepath.Clean(restoreOutputDir) != restoreOutputDir {
		return false, errors.New("image importer: restore output path must be absolute and clean")
	}
	file, info, err := openPathRegular(filepath.Join(restoreOutputDir, "disk.img"), "restore root disk")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer file.Close()
	return hasStripedQCOW2Marker(file, info.Size()), nil
}

func copyStripedRootDescriptor(sourceDir, imageDir, name string) error {
	if name != "disk.stripes.json" {
		return errors.New("image importer: invalid striped root descriptor name")
	}
	sourcePath := filepath.Join(sourceDir, name)
	if _, err := stripenbd.ReadDescriptor(sourcePath); err != nil {
		return err
	}
	source, before, err := openPathRegular(sourcePath, "striped root descriptor")
	if err != nil {
		return err
	}
	defer source.Close()
	if before.Size() <= 0 || before.Size() > 64<<10 {
		return errors.New("image importer: striped root descriptor has an invalid size")
	}
	data, err := io.ReadAll(io.LimitReader(source, (64<<10)+1))
	if err != nil {
		return fmt.Errorf("read striped root descriptor: %w", err)
	}
	after, err := source.Stat()
	if err != nil || !os.SameFile(before, after) || after.Size() != before.Size() || int64(len(data)) != before.Size() {
		return errors.New("image importer: striped root descriptor changed while copying")
	}
	destination := filepath.Join(imageDir, name)
	if err := writeCreate(destination, data); err != nil {
		return fmt.Errorf("write private striped root descriptor: %w", err)
	}
	if _, err := stripenbd.ReadDescriptor(destination); err != nil {
		_ = os.Remove(destination)
		return fmt.Errorf("validate copied striped root descriptor: %w", err)
	}
	return nil
}

func writeManifestLast(imageDir string, manifest Manifest) (string, error) {
	data, err := manifest.Encode()
	if err != nil {
		return "", err
	}
	manifestPath := filepath.Join(imageDir, "manifest.json")
	file, err := os.OpenFile(manifestPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", fmt.Errorf("image importer: create manifest: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return "", fmt.Errorf("image importer: write manifest: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return "", fmt.Errorf("image importer: sync manifest: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", fmt.Errorf("image importer: close manifest: %w", err)
	}
	return manifestPath, nil
}

func openPathRegular(path, label string) (*os.File, os.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, nil, fmt.Errorf("image importer: inspect %s: %w", label, err)
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("image importer: %s must be a regular non-symlink file", label)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("image importer: open %s: %w", label, err)
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() {
		_ = file.Close()
		if err != nil {
			return nil, nil, fmt.Errorf("image importer: stat %s: %w", label, err)
		}
		return nil, nil, fmt.Errorf("image importer: %s changed while opening or is not regular", label)
	}
	return file, after, nil
}

func copyOptionalString(value *string) *string {
	if value == nil {
		return nil
	}
	copyValue := *value
	return &copyValue
}

func pathsOverlap(first, second string) bool {
	first = filepath.Clean(first)
	second = filepath.Clean(second)
	return isPathWithin(first, second) || isPathWithin(second, first)
}

func isPathWithin(parent, candidate string) bool {
	relative, err := filepath.Rel(parent, candidate)
	if err != nil {
		return false
	}
	return relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)))
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}
