package supervisor

import "testing"

func TestSourcePageCacheReclamationRequiresMatchingRunRootLock(t *testing.T) {
	root := privateRunRoot(t)
	otherRoot := privateRunRoot(t)
	lock, err := acquireActiveRunRootLock(root)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()

	if _, err := reclaimSourcePageCacheUnderRunLock(nil, root, nil, 1); err == nil {
		t.Fatal("reclamation accepted a missing run-root lock")
	}
	if _, err := reclaimSourcePageCacheUnderRunLock(lock, otherRoot, nil, 1); err == nil {
		t.Fatal("reclamation accepted a lock for a different run root")
	}
	if _, err := reclaimSourcePageCacheUnderRunLock(lock, root, nil, 1); err == nil {
		t.Fatal("reclamation accepted a missing VMapple image tuple")
	}
}
