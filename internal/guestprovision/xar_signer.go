package guestprovision

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	xarHeaderSize         = 28
	maxXARTOCBytes        = 16 << 20
	xmlDSigNamespace      = "http://www.w3.org/2000/09/xmldsig#"
	xarHeaderChecksumSHA1 = 1
)

// xarSignerCertificateSHA256 reads only the bounded, compressed XAR table of
// contents and returns the first certificate embedded in its XML signature.
// pkgutil separately verifies that signature and its Gatekeeper trust chain.
func xarSignerCertificateSHA256(source io.ReaderAt, fileSize int64) (string, error) {
	if source == nil || fileSize < xarHeaderSize {
		return "", errors.New("XAR package is shorter than its header")
	}
	header := make([]byte, xarHeaderSize)
	if _, err := source.ReadAt(header, 0); err != nil {
		return "", fmt.Errorf("read XAR header: %w", err)
	}
	if string(header[:4]) != "xar!" || binary.BigEndian.Uint16(header[4:6]) != xarHeaderSize ||
		binary.BigEndian.Uint16(header[6:8]) != 1 || binary.BigEndian.Uint32(header[24:28]) != xarHeaderChecksumSHA1 {
		return "", errors.New("XAR header fields are unsupported")
	}
	compressedSize := binary.BigEndian.Uint64(header[8:16])
	uncompressedSize := binary.BigEndian.Uint64(header[16:24])
	if compressedSize == 0 || uncompressedSize == 0 || compressedSize > maxXARTOCBytes || uncompressedSize > maxXARTOCBytes ||
		uint64(xarHeaderSize)+compressedSize > uint64(fileSize) {
		return "", errors.New("XAR table of contents exceeds its size or file bound")
	}
	compressed := io.NewSectionReader(source, xarHeaderSize, int64(compressedSize))
	decompressed, err := zlib.NewReader(compressed)
	if err != nil {
		return "", fmt.Errorf("open XAR table of contents: %w", err)
	}
	toc, readErr := io.ReadAll(io.LimitReader(decompressed, int64(maxXARTOCBytes)+1))
	closeErr := decompressed.Close()
	if readErr != nil {
		return "", fmt.Errorf("read XAR table of contents: %w", readErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("close XAR table of contents: %w", closeErr)
	}
	if uint64(len(toc)) != uncompressedSize || len(toc) > maxXARTOCBytes {
		return "", errors.New("XAR table of contents size does not match its header")
	}

	decoder := xml.NewDecoder(bytes.NewReader(toc))
	var stack []xml.Name
	var signatureDepth int
	var sawRoot, sawTOC, sawSignature bool
	var certificates []string
	for {
		token, tokenErr := decoder.Token()
		if errors.Is(tokenErr, io.EOF) {
			break
		}
		if tokenErr != nil {
			return "", fmt.Errorf("parse XAR table of contents: %w", tokenErr)
		}
		switch value := token.(type) {
		case xml.StartElement:
			if len(stack) == 0 && value.Name.Local == "xar" {
				sawRoot = true
			}
			if len(stack) == 1 && stack[0].Local == "xar" && value.Name.Local == "toc" {
				sawTOC = true
			}
			if len(stack) == 2 && stack[0].Local == "xar" && stack[1].Local == "toc" && value.Name.Local == "signature" {
				if sawSignature {
					return "", errors.New("XAR contains more than one signature section")
				}
				sawSignature = true
				signatureDepth = len(stack) + 1
			}
			stack = append(stack, value.Name)
			if signatureDepth != 0 && value.Name.Space == xmlDSigNamespace && value.Name.Local == "X509Certificate" {
				if len(stack) != 6 || stack[3].Space != xmlDSigNamespace || stack[3].Local != "KeyInfo" ||
					stack[4].Space != xmlDSigNamespace || stack[4].Local != "X509Data" {
					return "", errors.New("XAR signer certificate is outside the signed KeyInfo chain")
				}
				var text string
				if err := decoder.DecodeElement(&text, &value); err != nil {
					return "", fmt.Errorf("read XAR signer certificate: %w", err)
				}
				certificates = append(certificates, strings.Join(strings.Fields(text), ""))
				stack = stack[:len(stack)-1]
			}
		case xml.EndElement:
			if len(stack) != 0 && signatureDepth == len(stack) && value.Name.Local == "signature" {
				signatureDepth = 0
			}
			if len(stack) != 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	if !sawRoot || !sawTOC || !sawSignature || len(certificates) != 3 {
		return "", errors.New("XAR signature certificate chain must contain exactly three certificates")
	}
	leafDER, err := base64.StdEncoding.DecodeString(certificates[0])
	if err != nil {
		return "", fmt.Errorf("decode XAR signer certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return "", fmt.Errorf("parse XAR signer certificate: %w", err)
	}
	fingerprint := sha256.Sum256(leaf.Raw)
	return hex.EncodeToString(fingerprint[:]), nil
}
