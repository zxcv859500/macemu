package job

import (
	"bytes"
	"errors"
	"io"
	"sort"
)

// Resolved values are valid UTF-8 without NUL, so a NUL byte is a safe marker
// that cannot accidentally reproduce any part of a secret value.
var secretLogMarker = []byte{0}

// secretRedactingWriter withholds a bounded suffix so secret values split
// across guest output frames are still removed before output is persisted.
type secretRedactingWriter struct {
	destination           io.Writer
	patterns              [][]byte
	pending               []byte
	redacted              []bool
	maxPattern            int
	redactionContinuation bool
	closed                bool
}

func newSecretRedactor(destination io.Writer, values map[string][]byte) *secretRedactingWriter {
	patterns := make([][]byte, 0, len(values))
	for _, value := range values {
		if len(value) == 0 {
			continue
		}
		duplicate := false
		for _, pattern := range patterns {
			if bytes.Equal(pattern, value) {
				duplicate = true
				break
			}
		}
		if duplicate {
			continue
		}
		patterns = append(patterns, value)
	}
	sort.Slice(patterns, func(i, j int) bool { return len(patterns[i]) > len(patterns[j]) })
	redactor := &secretRedactingWriter{destination: destination, patterns: patterns}
	if len(patterns) != 0 {
		redactor.maxPattern = len(patterns[0])
	}
	return redactor
}

func (writer *secretRedactingWriter) Write(data []byte) (int, error) {
	if writer.closed {
		return 0, errors.New("job output redactor is closed")
	}
	if len(data) == 0 {
		return 0, nil
	}
	if writer.maxPattern == 0 {
		if err := writeFull(writer.destination, data); err != nil {
			return 0, err
		}
		return len(data), nil
	}
	writer.pending = append(writer.pending, data...)
	writer.redacted = append(writer.redacted, make([]bool, len(data))...)
	if err := writer.process(false); err != nil {
		return 0, err
	}
	return len(data), nil
}

func (writer *secretRedactingWriter) Flush() error {
	if writer.closed {
		return nil
	}
	writer.closed = true
	defer func() {
		clear(writer.pending)
		writer.pending = nil
		clear(writer.redacted)
		writer.redacted = nil
		writer.patterns = nil
		writer.maxPattern = 0
		writer.redactionContinuation = false
	}()
	if writer.maxPattern == 0 {
		return nil
	}
	return writer.process(true)
}

func (writer *secretRedactingWriter) process(final bool) error {
	// Find every complete occurrence before emitting the safe prefix. Marking all
	// matches, instead of consuming the first greedy match, redacts overlapping
	// secret values as one union and carries any masked suffix across writes.
	for start := 0; start < len(writer.pending); start++ {
		for _, pattern := range writer.patterns {
			if !bytes.HasPrefix(writer.pending[start:], pattern) {
				continue
			}
			end := start + len(pattern)
			for index := start; index < end; index++ {
				writer.redacted[index] = true
			}
		}
	}

	safeEnd := len(writer.pending)
	if !final {
		safeEnd -= writer.maxPattern - 1
		if safeEnd < 0 {
			safeEnd = 0
		}
	}
	lastEmittedByteRedacted := safeEnd > 0 && writer.redacted[safeEnd-1]
	output := make([]byte, 0, safeEnd)
	continuing := writer.redactionContinuation
	for offset := 0; offset < safeEnd; {
		if !writer.redacted[offset] {
			output = append(output, writer.pending[offset])
			offset++
			continuing = false
			continue
		}
		start := offset
		for offset < safeEnd && writer.redacted[offset] {
			offset++
		}
		if start != 0 || !continuing {
			output = append(output, secretLogMarker...)
		}
		continuing = true
	}
	if len(output) != 0 {
		if err := writeFull(writer.destination, output); err != nil {
			return err
		}
	}
	if safeEnd != 0 {
		clear(writer.pending[:safeEnd])
		copy(writer.pending, writer.pending[safeEnd:])
		writer.pending = writer.pending[:len(writer.pending)-safeEnd]
		clear(writer.redacted[:safeEnd])
		copy(writer.redacted, writer.redacted[safeEnd:])
		writer.redacted = writer.redacted[:len(writer.redacted)-safeEnd]
	}
	if final {
		clear(writer.pending)
		writer.pending = nil
		clear(writer.redacted)
		writer.redacted = nil
		writer.redactionContinuation = false
	} else if safeEnd != 0 {
		writer.redactionContinuation = lastEmittedByteRedacted
	}
	return nil
}

func writeFull(destination io.Writer, data []byte) error {
	for len(data) != 0 {
		written, err := destination.Write(data)
		if err != nil {
			return err
		}
		if written <= 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}

func wipeSecretValues(values map[string][]byte) {
	for key, value := range values {
		clear(value)
		delete(values, key)
	}
}
