//go:build cgo

package indexeddeflate

/*
#cgo LDFLAGS: -lz
#include <stdint.h>
#include <stdlib.h>
#include <zlib.h>

typedef struct {
	z_stream stream;
} macemu_deflate_inflater;

static macemu_deflate_inflater *macemu_deflate_inflater_new(
	const unsigned char *dictionary, uint32_t dictionary_len, uint8_t bits,
	unsigned char prime_value, int *status) {
	macemu_deflate_inflater *inflater = (macemu_deflate_inflater *)calloc(1, sizeof(macemu_deflate_inflater));
	if (inflater == NULL) {
		*status = Z_MEM_ERROR;
		return NULL;
	}
	int ret = inflateInit2(&inflater->stream, -MAX_WBITS);
	if (ret == Z_OK && dictionary_len != 0) {
		ret = inflateSetDictionary(&inflater->stream, dictionary, dictionary_len);
	}
	if (ret == Z_OK && bits != 0) {
		ret = inflatePrime(&inflater->stream, bits, prime_value);
	}
	if (ret != Z_OK) {
		if (inflater->stream.state != NULL) {
			inflateEnd(&inflater->stream);
		}
		free(inflater);
		*status = ret;
		return NULL;
	}
	*status = Z_OK;
	return inflater;
}

static int macemu_deflate_inflater_feed(macemu_deflate_inflater *inflater,
	const unsigned char *input, size_t input_len, unsigned char *output,
	size_t output_len, size_t *consumed, size_t *produced) {
	if (input_len > UINT_MAX || output_len > UINT_MAX) return Z_STREAM_ERROR;
	inflater->stream.next_in = (Bytef *)input;
	inflater->stream.avail_in = (uInt)input_len;
	inflater->stream.next_out = output;
	inflater->stream.avail_out = (uInt)output_len;
	int ret = inflate(&inflater->stream, Z_NO_FLUSH);
	*consumed = input_len - inflater->stream.avail_in;
	*produced = output_len - inflater->stream.avail_out;
	// The caller passes Go byte slices. Do not leave pointers to them in z_stream.
	inflater->stream.next_in = Z_NULL;
	inflater->stream.avail_in = 0;
	inflater->stream.next_out = Z_NULL;
	inflater->stream.avail_out = 0;
	return ret;
}

static const char *macemu_deflate_inflater_message(macemu_deflate_inflater *inflater) {
	return inflater->stream.msg == NULL ? "invalid DEFLATE checkpoint" : inflater->stream.msg;
}

static void macemu_deflate_inflater_free(macemu_deflate_inflater *inflater) {
	if (inflater == NULL) return;
	inflateEnd(&inflater->stream);
	free(inflater);
}
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"io"
	"unsafe"
)

func decodeCheckpointRegion(ctx context.Context, source io.ReaderAt, point Checkpoint, compressedSize, regionBytes uint64) ([]byte, error) {
	inputOffset := point.CompressedOffset
	var primeValue byte
	if point.Bits != 0 {
		var first [1]byte
		if err := readCheckpointSourceAt(ctx, source, first[:], int64(inputOffset)); err != nil {
			return nil, fmt.Errorf("read DEFLATE checkpoint bits: %w", err)
		}
		primeValue = first[0] >> (8 - point.Bits)
		inputOffset++
	}

	var dictionary *C.uchar
	if len(point.Dictionary) != 0 {
		dictionary = (*C.uchar)(unsafe.Pointer(&point.Dictionary[0]))
	}
	var status C.int
	inflater := C.macemu_deflate_inflater_new(dictionary, C.uint32_t(len(point.Dictionary)), C.uint8_t(point.Bits), C.uchar(primeValue), &status)
	if inflater == nil {
		return nil, fmt.Errorf("initialize zlib DEFLATE checkpoint (%d)", int(status))
	}
	defer C.macemu_deflate_inflater_free(inflater)

	region := make([]byte, int(regionBytes))
	inputBuffer := make([]byte, 64<<10)
	var pending []byte
	var inputErr error
	outputOffset := 0
	for outputOffset < len(region) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(pending) == 0 {
			if inputOffset >= compressedSize {
				return nil, io.ErrUnexpectedEOF
			}
			readLen := len(inputBuffer)
			if remaining := compressedSize - inputOffset; uint64(readLen) > remaining {
				readLen = int(remaining)
			}
			n, err := readCheckpointSource(ctx, source, inputBuffer[:readLen], int64(inputOffset))
			if n == 0 {
				if err != nil {
					return nil, err
				}
				return nil, io.ErrNoProgress
			}
			pending = inputBuffer[:n]
			inputErr = err
		}

		var consumed, produced C.size_t
		status := C.macemu_deflate_inflater_feed(
			inflater,
			(*C.uchar)(unsafe.Pointer(&pending[0])), C.size_t(len(pending)),
			(*C.uchar)(unsafe.Pointer(&region[outputOffset])), C.size_t(len(region)-outputOffset),
			&consumed, &produced,
		)
		consumedBytes, producedBytes := int(consumed), int(produced)
		pending = pending[consumedBytes:]
		inputOffset += uint64(consumedBytes)
		outputOffset += producedBytes
		if outputOffset == len(region) {
			return region, nil
		}
		if status == C.Z_STREAM_END {
			return nil, io.ErrUnexpectedEOF
		}
		if status != C.Z_OK && status != C.Z_BUF_ERROR {
			message := C.GoString(C.macemu_deflate_inflater_message(inflater))
			return nil, fmt.Errorf("zlib rejected DEFLATE checkpoint (%d): %s", int(status), message)
		}
		if consumedBytes == 0 && producedBytes == 0 {
			if len(pending) != 0 {
				return nil, errors.New("zlib DEFLATE checkpoint decoder made no progress")
			}
			if inputErr != nil {
				return nil, errors.Join(io.ErrUnexpectedEOF, inputErr)
			}
		}
	}
	return region, nil
}

func readCheckpointSource(ctx context.Context, source io.ReaderAt, buffer []byte, offset int64) (int, error) {
	if contextual, ok := source.(contextReaderAt); ok {
		return contextual.ReadAtContext(ctx, buffer, offset)
	}
	return source.ReadAt(buffer, offset)
}

func readCheckpointSourceAt(ctx context.Context, source io.ReaderAt, buffer []byte, offset int64) error {
	n, err := readCheckpointSource(ctx, source, buffer, offset)
	if n == len(buffer) {
		return nil
	}
	if err == nil {
		err = io.ErrUnexpectedEOF
	}
	return err
}
