package job

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestInspectArtifactsReportsDigestsMissingAndUnknownPaths(t *testing.T) {
	root := privateTempDir(t)
	writePrivateFile(t, root, "project/build/smoke", []byte("verified artifact"))
	if err := os.Symlink("build/smoke", filepath.Join(root, "project", "linked")); err != nil {
		t.Fatal(err)
	}
	spec := artifactTestSpec(t,
		Artifact{Path: "project/build/smoke", Required: true},
		Artifact{Path: "project/absent", Required: false},
		Artifact{Path: "project/linked", Required: false},
	)
	evidence, err := InspectArtifacts(context.Background(), root, spec, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	want := []ArtifactEvidence{
		{Path: "project/build/smoke", Status: ArtifactPresent, Size: int64(len("verified artifact")), SHA256: artifactDigest([]byte("verified artifact"))},
		{Path: "project/absent", Status: ArtifactMissing},
		{Path: "project/linked", Status: ArtifactUnknown},
	}
	if len(evidence) != len(want) {
		t.Fatalf("evidence=%+v", evidence)
	}
	for index := range want {
		if evidence[index] != want[index] {
			t.Errorf("evidence[%d]=%+v, want %+v", index, evidence[index], want[index])
		}
	}
	if err := ValidateArtifactEvidence(spec, evidence); err != nil {
		t.Fatalf("validate inspection evidence: %v", err)
	}
}

func TestInspectArtifactsEnforcesAggregateLimitWithoutLosingLaterEvidence(t *testing.T) {
	root := privateTempDir(t)
	writePrivateFile(t, root, "too-large", make([]byte, 1<<20+1))
	writePrivateFile(t, root, "small", []byte("small"))
	spec := artifactTestSpec(t, Artifact{Path: "too-large"}, Artifact{Path: "small"})
	spec.ArtifactLimitMiB = 1
	evidence, err := InspectArtifacts(context.Background(), root, spec, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if evidence[0] != (ArtifactEvidence{Path: "too-large", Status: ArtifactUnknown}) ||
		evidence[1] != (ArtifactEvidence{Path: "small", Status: ArtifactPresent, Size: 5, SHA256: artifactDigest([]byte("small"))}) {
		t.Fatalf("over-budget evidence=%+v", evidence)
	}
}

func TestInspectArtifactsRejectsInvalidRootAndHonorsCancellation(t *testing.T) {
	root := privateTempDir(t)
	spec := artifactTestSpec(t, Artifact{Path: "missing"})
	if _, err := InspectArtifacts(context.Background(), filepath.Join(root, "missing-root"), spec, DefaultPolicy()); err == nil {
		t.Fatal("inspection accepted a missing root")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := InspectArtifacts(ctx, root, spec, DefaultPolicy()); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled inspection error=%v", err)
	}
	if _, err := InspectArtifacts(context.Background(), root, Spec{}, DefaultPolicy()); err == nil {
		t.Fatal("inspection accepted an invalid spec")
	}
}
