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
	destination io.Writer
	patterns    [][]byte
	pending     []byte
	maxPattern  int
	closed      bool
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
		writer.patterns = nil
		writer.maxPattern = 0
	}()
	if writer.maxPattern == 0 {
		return nil
	}
	return writer.process(true)
}

func (writer *secretRedactingWriter) process(final bool) error {
	safeEnd := len(writer.pending)
	if !final {
		safeEnd -= writer.maxPattern - 1
		if safeEnd < 0 {
			safeEnd = 0
		}
	}
	output := make([]byte, 0, safeEnd)
	offset := 0
	for offset < safeEnd {
		var match []byte
		for _, pattern := range writer.patterns {
			if bytes.HasPrefix(writer.pending[offset:], pattern) {
				match = pattern
				break
			}
		}
		if match != nil {
			output = append(output, secretLogMarker...)
			offset += len(match)
			continue
		}
		output = append(output, writer.pending[offset])
		offset++
	}
	consumed := offset
	if final {
		for offset < len(writer.pending) {
			var match []byte
			for _, pattern := range writer.patterns {
				if bytes.HasPrefix(writer.pending[offset:], pattern) {
					match = pattern
					break
				}
			}
			if match != nil {
				output = append(output, secretLogMarker...)
				offset += len(match)
				continue
			}
			output = append(output, writer.pending[offset])
			offset++
		}
	}
	consumed = offset
	if len(output) != 0 {
		if err := writeFull(writer.destination, output); err != nil {
			return err
		}
	}
	clear(writer.pending[:consumed])
	copy(writer.pending, writer.pending[consumed:])
	writer.pending = writer.pending[:len(writer.pending)-consumed]
	if final {
		clear(writer.pending)
		writer.pending = nil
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
