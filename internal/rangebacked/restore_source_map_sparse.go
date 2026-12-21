package rangebacked

// sparseDataRange identifies an allocated byte interval in a raw restore file.
// The intervals are sorted, non-overlapping, and contained in the query range.
type sparseDataRange struct {
	Offset uint64
	Length uint64
}
