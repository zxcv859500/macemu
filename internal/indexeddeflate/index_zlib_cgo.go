//go:build cgo

package indexeddeflate

/*
#cgo LDFLAGS: -lz
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define MACEMU_INPUT_BYTES (128 * 1024)
#define MACEMU_OUTPUT_BYTES (64 * 1024)
#define MACEMU_WINDOW_BYTES (32 * 1024)

typedef struct {
	uint64_t out;
	uint64_t in;
	uint8_t bits;
	uint32_t dict_len;
	unsigned char dict[MACEMU_WINDOW_BYTES];
} macemu_checkpoint;

typedef struct {
	z_stream z;
	unsigned char input[MACEMU_INPUT_BYTES];
	size_t input_len;
	unsigned char output[MACEMU_OUTPUT_BYTES];
	macemu_checkpoint **points;
	size_t point_count;
	size_t point_cap;
	uint64_t next_point;
	uint64_t stride;
	uint32_t crc32;
	int ended;
	char error[192];
} macemu_indexer;

static macemu_indexer *macemu_indexer_new(uint64_t stride) {
	macemu_indexer *s = (macemu_indexer *)calloc(1, sizeof(macemu_indexer));
	if (s == NULL) return NULL;
	if (inflateInit2(&s->z, -MAX_WBITS) != Z_OK) {
		free(s);
		return NULL;
	}
	s->stride = stride;
	s->next_point = stride;
	s->crc32 = (uint32_t)crc32(0L, Z_NULL, 0);
	macemu_checkpoint *first = (macemu_checkpoint *)calloc(1, sizeof(macemu_checkpoint));
	if (first == NULL) {
		inflateEnd(&s->z);
		free(s);
		return NULL;
	}
	s->points = (macemu_checkpoint **)malloc(sizeof(macemu_checkpoint *));
	if (s->points == NULL) {
		free(first);
		inflateEnd(&s->z);
		free(s);
		return NULL;
	}
	s->points[0] = first;
	s->point_count = 1;
	s->point_cap = 1;
	return s;
}

static void macemu_indexer_free(macemu_indexer *s) {
	if (s == NULL) return;
	for (size_t i = 0; i < s->point_count; ++i) free(s->points[i]);
	free(s->points);
	inflateEnd(&s->z);
	free(s);
}

static int macemu_save_checkpoint(macemu_indexer *s) {
	uint64_t out = (uint64_t)s->z.total_out;
	uint64_t in = (uint64_t)s->z.total_in;
	uint8_t bits = (uint8_t)(s->z.data_type & 7);
	if (out == 0 || out < s->next_point || out == s->points[s->point_count - 1]->out) return Z_OK;
	if (bits != 0) {
		if (in == 0) return Z_STREAM_ERROR;
		in--;
	}
	if (s->point_count == s->point_cap) {
		size_t cap = s->point_cap * 2;
		macemu_checkpoint **points = (macemu_checkpoint **)realloc(s->points, cap * sizeof(macemu_checkpoint *));
		if (points == NULL) return Z_MEM_ERROR;
		s->points = points;
		s->point_cap = cap;
	}
	macemu_checkpoint *point = (macemu_checkpoint *)calloc(1, sizeof(macemu_checkpoint));
	if (point == NULL) return Z_MEM_ERROR;
	point->out = out;
	point->in = in;
	point->bits = bits;
	uInt dict_len = 0;
	int ret = inflateGetDictionary(&s->z, point->dict, &dict_len);
	if (ret != Z_OK) {
		free(point);
		return ret;
	}
	point->dict_len = dict_len;
	s->points[s->point_count++] = point;
	while (s->next_point <= out) {
		if (UINT64_MAX - s->next_point < s->stride) {
			s->next_point = UINT64_MAX;
			break;
		}
		s->next_point += s->stride;
	}
	return Z_OK;
}

static int macemu_indexer_feed(macemu_indexer *s, const unsigned char *data, size_t len) {
	if (s == NULL || (len != 0 && data == NULL)) return Z_STREAM_ERROR;
	if (s->ended && len != 0) return Z_DATA_ERROR;
	if (len > sizeof(s->input) - s->input_len) return Z_BUF_ERROR;
	memcpy(s->input + s->input_len, data, len);
	s->input_len += len;
	for (;;) {
		size_t before = s->input_len;
		uLong before_out = s->z.total_out;
		s->z.next_in = s->input;
		s->z.avail_in = (uInt)s->input_len;
		s->z.next_out = s->output;
		s->z.avail_out = sizeof(s->output);
		int ret = inflate(&s->z, Z_BLOCK);
		uInt produced = (uInt)(sizeof(s->output) - s->z.avail_out);
		if (produced != 0) s->crc32 = (uint32_t)crc32(s->crc32, s->output, produced);
		s->input_len = s->z.avail_in;
		if (s->input_len != 0) memmove(s->input, s->z.next_in, s->input_len);
		if (ret == Z_STREAM_END) {
			s->ended = 1;
			if (s->input_len != 0) {
				strncpy(s->error, "trailing bytes after raw DEFLATE stream", sizeof(s->error) - 1);
				return Z_DATA_ERROR;
			}
			// The final block boundary is not a restart point: it can point at
			// the end of the member with residual bits, outside the valid input
			// range. The previous block checkpoint already bounds the last read.
			return Z_OK;
		}
		if ((s->z.data_type & 128) != 0) {
			int saved = macemu_save_checkpoint(s);
			if (saved != Z_OK) {
				strncpy(s->error, "could not save DEFLATE checkpoint", sizeof(s->error) - 1);
				return saved;
			}
		}
		if (ret != Z_OK && ret != Z_BUF_ERROR) {
			strncpy(s->error, s->z.msg == NULL ? "invalid raw DEFLATE stream" : s->z.msg, sizeof(s->error) - 1);
			return ret;
		}
		if (s->input_len == 0) return Z_OK;
		if (before == s->input_len && before_out == s->z.total_out) {
			if (s->input_len == sizeof(s->input)) {
				strncpy(s->error, "DEFLATE decoder retained a full input buffer", sizeof(s->error) - 1);
				return Z_BUF_ERROR;
			}
			return Z_OK;
		}
	}
}

static int macemu_indexer_finish(macemu_indexer *s, uint64_t compressed, uint64_t uncompressed) {
	if (s == NULL) return Z_STREAM_ERROR;
	if (!s->ended) {
		for (;;) {
			s->z.next_in = s->input;
			s->z.avail_in = (uInt)s->input_len;
			s->z.next_out = s->output;
			s->z.avail_out = sizeof(s->output);
			uLong before_out = s->z.total_out;
			int ret = inflate(&s->z, Z_FINISH);
			uInt produced = (uInt)(sizeof(s->output) - s->z.avail_out);
			if (produced != 0) s->crc32 = (uint32_t)crc32(s->crc32, s->output, produced);
			s->input_len = s->z.avail_in;
			if (s->input_len != 0) memmove(s->input, s->z.next_in, s->input_len);
			if (ret == Z_STREAM_END) {
				s->ended = 1;
				break;
			}
			if (ret != Z_OK || s->z.total_out == before_out) {
				strncpy(s->error, "truncated raw DEFLATE stream", sizeof(s->error) - 1);
				return ret == Z_OK ? Z_BUF_ERROR : ret;
			}
		}
	}
	if (s->input_len != 0 || (uint64_t)s->z.total_in != compressed || (uint64_t)s->z.total_out != uncompressed) {
		strncpy(s->error, "raw DEFLATE sizes do not match the ZIP member", sizeof(s->error) - 1);
		return Z_DATA_ERROR;
	}
	return Z_OK;
}

static size_t macemu_indexer_count(macemu_indexer *s) {
	return s == NULL ? 0 : s->point_count;
}

static uint32_t macemu_indexer_crc32(macemu_indexer *s) {
	return s == NULL ? 0 : s->crc32;
}

static int macemu_indexer_get(macemu_indexer *s, size_t n, uint64_t *out, uint64_t *in, uint8_t *bits, uint32_t *dict_len, unsigned char *dict) {
	if (s == NULL || n >= s->point_count || out == NULL || in == NULL || bits == NULL || dict_len == NULL || dict == NULL) return Z_STREAM_ERROR;
	macemu_checkpoint *point = s->points[n];
	*out = point->out;
	*in = point->in;
	*bits = point->bits;
	*dict_len = point->dict_len;
	memcpy(dict, point->dict, point->dict_len);
	return Z_OK;
}

static const char *macemu_indexer_error(macemu_indexer *s) {
	return s == NULL ? "could not allocate zlib indexer" : s->error;
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

type zlibIndexer struct {
	state *C.macemu_indexer
}

func newZlibIndexer(stride uint64) (*zlibIndexer, error) {
	state := C.macemu_indexer_new(C.uint64_t(stride))
	if state == nil {
		return nil, ErrIndexBuildRequires
	}
	return &zlibIndexer{state: state}, nil
}

func (indexer *zlibIndexer) Feed(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	status := C.macemu_indexer_feed(indexer.state, (*C.uchar)(unsafe.Pointer(&data[0])), C.size_t(len(data)))
	return indexer.status(status)
}

func (indexer *zlibIndexer) Finish(compressedSize, uncompressedSize uint64) error {
	return indexer.status(C.macemu_indexer_finish(indexer.state, C.uint64_t(compressedSize), C.uint64_t(uncompressedSize)))
}

func (indexer *zlibIndexer) Checkpoints() ([]Checkpoint, error) {
	count := uint64(C.macemu_indexer_count(indexer.state))
	if count == 0 || count > uint64(MaxIndexBytes/(windowBytes+32)) {
		return nil, fmt.Errorf("%w: checkpoint count exceeds storage bound", ErrInvalidIndex)
	}
	points := make([]Checkpoint, int(count))
	for n := range points {
		dictionary := make([]byte, windowBytes)
		var out, in C.uint64_t
		var bits C.uint8_t
		var dictionaryLen C.uint32_t
		status := C.macemu_indexer_get(indexer.state, C.size_t(n), &out, &in, &bits, &dictionaryLen, (*C.uchar)(unsafe.Pointer(&dictionary[0])))
		if err := indexer.status(status); err != nil {
			return nil, err
		}
		if dictionaryLen > windowBytes {
			return nil, fmt.Errorf("%w: zlib returned an invalid dictionary length", ErrInvalidIndex)
		}
		points[n] = Checkpoint{
			UncompressedOffset: uint64(out),
			CompressedOffset:   uint64(in),
			Bits:               uint8(bits),
			Dictionary:         dictionary[:int(dictionaryLen)],
		}
	}
	return points, nil
}

func (indexer *zlibIndexer) CRC32() uint32 {
	return uint32(C.macemu_indexer_crc32(indexer.state))
}

func (indexer *zlibIndexer) status(status C.int) error {
	if status == C.Z_OK {
		return nil
	}
	return fmt.Errorf("zlib indexed DEFLATE builder failed (%d): %s", int(status), C.GoString(C.macemu_indexer_error(indexer.state)))
}

func (indexer *zlibIndexer) Close() {
	if indexer != nil && indexer.state != nil {
		C.macemu_indexer_free(indexer.state)
		indexer.state = nil
	}
}
