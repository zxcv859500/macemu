package job

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// InspectArtifacts reads only the paths declared by the job and returns
// ticket-ready evidence for each one. Unsafe, non-regular, unreadable, and
// over-budget paths are reported as unknown so callers never mistake an
// inspection failure for a guest-confirmed omission.
func InspectArtifacts(ctx context.Context, jobRoot string, spec Spec, policy Policy) ([]ArtifactEvidence, error) {
	if ctx == nil {
		return nil, errors.New("job artifacts: inspection context is required")
	}
	if err := spec.Validate(policy); err != nil {
		return nil, err
	}
	source, err := NewLocalArtifactSource(jobRoot)
	if err != nil {
		return nil, fmt.Errorf("job artifacts: open inspection root: %w", err)
	}
	defer source.Close()

	limit := int64(spec.ArtifactLimitMiB) << 20
	var hashed int64
	evidence := make([]ArtifactEvidence, 0, len(spec.Artifacts))
	for _, artifact := range spec.Artifacts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		item := ArtifactEvidence{Path: artifact.Path, Status: ArtifactUnknown}
		reader, openErr := source.OpenArtifact(ctx, artifact.Path)
		if openErr != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if errors.Is(openErr, os.ErrNotExist) {
				item.Status = ArtifactMissing
			}
			evidence = append(evidence, item)
			continue
		}
		file, ok := reader.(*os.File)
		if !ok {
			_ = reader.Close()
			evidence = append(evidence, item)
			continue
		}
		before, statErr := file.Stat()
		if statErr != nil || !before.Mode().IsRegular() || before.Size() < 0 || before.Size() > limit-hashed {
			_ = file.Close()
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			evidence = append(evidence, item)
			continue
		}

		hash := sha256.New()
		readBytes, readErr := io.Copy(hash, io.LimitReader(contextReader{ctx: ctx, reader: file}, before.Size()+1))
		after, afterErr := file.Stat()
		closeErr := file.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if readErr != nil || closeErr != nil || afterErr != nil || readBytes != before.Size() ||
			!after.Mode().IsRegular() || after.Size() != before.Size() || !os.SameFile(before, after) {
			evidence = append(evidence, item)
			continue
		}
		item.Status = ArtifactPresent
		item.Size = readBytes
		item.SHA256 = "sha256:" + strings.ToLower(hex.EncodeToString(hash.Sum(nil)))
		hashed += readBytes
		evidence = append(evidence, item)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return evidence, nil
}
