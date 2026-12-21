package rangebacked

import (
	"errors"
	"math"
)

const sourcePageCacheDirectoryEntrySlackBytes = uint64(512)
const sourcePageCacheDirectoryBaseSlackBytes = uint64(1 << 20)

// PersistentSourcePageCachePhysicalPeakBound returns a conservative physical
// allocation bound for a persistent cache at maxBytes, including block
// rounding, one serialized temporary page write, and directory/inode growth.
// minPageBytes and maxPageBytes are derived from the pinned range map. There
// can be at most one short final page per source, in addition to full pages.
func PersistentSourcePageCachePhysicalPeakBound(maxBytes, minPageBytes, maxPageBytes, sourceCount, allocationUnitBytes uint64) (uint64, error) {
	if maxBytes == 0 || maxBytes > MaxPersistentSourcePageCacheBytes || minPageBytes == 0 || maxPageBytes < minPageBytes || sourceCount == 0 || allocationUnitBytes == 0 {
		return 0, errors.New("range-backed disk: invalid persistent source page-cache storage bound")
	}
	fullPageFileBytes := minPageBytes + sourcePageCacheHeaderBytes
	if fullPageFileBytes < minPageBytes {
		return 0, errors.New("range-backed disk: persistent source page-cache page size overflow")
	}
	entries := maxBytes / fullPageFileBytes
	if sourceCount > math.MaxUint64-entries {
		return 0, errors.New("range-backed disk: persistent source page-cache entry count overflow")
	}
	entries += sourceCount
	allocationSlack := allocationUnitBytes - 1
	if allocationSlack > math.MaxUint64-sourcePageCacheDirectoryEntrySlackBytes {
		return 0, errors.New("range-backed disk: persistent source page-cache allocation unit overflow")
	}
	perEntrySlack := allocationSlack + sourcePageCacheDirectoryEntrySlackBytes
	if entries != 0 && perEntrySlack > math.MaxUint64/entries {
		return 0, errors.New("range-backed disk: persistent source page-cache allocation slack overflow")
	}
	entrySlack := entries * perEntrySlack
	if entrySlack > math.MaxUint64-maxBytes {
		return 0, errors.New("range-backed disk: persistent source page-cache peak overflow")
	}
	peak := maxBytes + entrySlack
	temporaryBytes := maxPageBytes + sourcePageCacheHeaderBytes
	if temporaryBytes < maxPageBytes {
		return 0, errors.New("range-backed disk: persistent source page-cache temporary size overflow")
	}
	if temporaryBytes > maxBytes {
		// write() skips pages larger than the cache's complete logical bound.
		temporaryBytes = 0
	}
	if temporaryBytes != 0 {
		if allocationSlack > math.MaxUint64-temporaryBytes || temporaryBytes+allocationSlack > math.MaxUint64-peak {
			return 0, errors.New("range-backed disk: persistent source page-cache temporary allocation overflow")
		}
		temporaryBytes += allocationSlack
		peak += temporaryBytes
	}
	metadataSlack := sourcePageCacheDirectoryBaseSlackBytes
	if entries > (math.MaxUint64-metadataSlack)/256 {
		return 0, errors.New("range-backed disk: persistent source page-cache metadata allocation overflow")
	}
	metadataSlack += entries * 256
	if metadataSlack > math.MaxUint64-peak {
		return 0, errors.New("range-backed disk: persistent source page-cache peak overflow")
	}
	return peak + metadataSlack, nil
}
