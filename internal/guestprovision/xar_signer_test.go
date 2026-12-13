package guestprovision

import (
	"bytes"
	"compress/zlib"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestXARSignerCertificateSHA256ReadsBoundedSignedTOC(t *testing.T) {
	data, fingerprint := makeTestXAR(t)
	got, err := xarSignerCertificateSHA256(bytes.NewReader(data), int64(len(data)))
	if err != nil || got != fingerprint {
		t.Fatalf("xarSignerCertificateSHA256() = %q, %v; want %q", got, err, fingerprint)
	}
	if _, err := xarSignerCertificateSHA256(bytes.NewReader(data[:len(data)-1]), int64(len(data)-1)); err == nil {
		t.Fatal("XAR signer parser accepted a truncated file")
	}
	if _, err := xarSignerCertificateSHA256(bytes.NewReader(data), int64(len(data)-1)); err == nil {
		t.Fatal("XAR signer parser accepted a truncated declared file size")
	}
	wrongHeader := append([]byte(nil), data...)
	wrongHeader[27] = 2
	if _, err := xarSignerCertificateSHA256(bytes.NewReader(wrongHeader), int64(len(wrongHeader))); err == nil {
		t.Fatal("XAR signer parser accepted an unsupported checksum algorithm")
	}
}

func TestXARSignerCertificateSHA256MatchesPinnedAppleSDK(t *testing.T) {
	packagePath := os.Getenv("MACEMU_TEST_APPLE_SDK_PACKAGE")
	if packagePath == "" {
		t.Skip("set MACEMU_TEST_APPLE_SDK_PACKAGE to the verified temporary Apple SDK package")
	}
	profilePath := filepath.Join("..", "..", "profiles", "toolchains", "apple-macos15.5-sdk.json")
	profileData, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	var profile struct {
		Package struct {
			SizeBytes uint64 `json:"size_bytes"`
			SHA256    string `json:"sha256"`
		} `json:"package"`
		XARSignature struct {
			LeafSHA256 string `json:"leaf_sha256"`
		} `json:"xar_signature"`
	}
	if err := json.Unmarshal(profileData, &profile); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(packagePath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 0 || uint64(info.Size()) != profile.Package.SizeBytes {
		t.Fatalf("Apple SDK package file metadata=%v error=%v", info, err)
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != profile.Package.SHA256 {
		t.Fatalf("Apple SDK package SHA-256=%s, want %s", got, profile.Package.SHA256)
	}
	fingerprint, err := xarSignerCertificateSHA256(file, info.Size())
	if err != nil || fingerprint != profile.XARSignature.LeafSHA256 {
		t.Fatalf("Apple SDK XAR signer SHA-256=%s, error=%v, want %s", fingerprint, err, profile.XARSignature.LeafSHA256)
	}
}

func makeTestXAR(t *testing.T) ([]byte, string) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Software Update", Organization: []string{"Apple Inc."}, Country: []string{"US"}},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(certificate)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(parsed.Raw)
	certificateDigest := hex.EncodeToString(fingerprint[:])
	certificateText := base64.StdEncoding.EncodeToString(certificate)
	toc := []byte(`<?xml version="1.0"?><xar><toc><signature style="RSA"><ds:KeyInfo xmlns:ds="` + xmlDSigNamespace + `"><ds:X509Data><ds:X509Certificate>` + certificateText + `</ds:X509Certificate><ds:X509Certificate>` + certificateText + `</ds:X509Certificate><ds:X509Certificate>` + certificateText + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></signature></toc></xar>`)
	var compressed bytes.Buffer
	writer := zlib.NewWriter(&compressed)
	if _, err := writer.Write(toc); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	header := make([]byte, xarHeaderSize)
	copy(header[:4], "xar!")
	binary.BigEndian.PutUint16(header[4:6], xarHeaderSize)
	binary.BigEndian.PutUint16(header[6:8], 1)
	binary.BigEndian.PutUint64(header[8:16], uint64(compressed.Len()))
	binary.BigEndian.PutUint64(header[16:24], uint64(len(toc)))
	binary.BigEndian.PutUint32(header[24:28], xarHeaderChecksumSHA1)
	return append(header, compressed.Bytes()...), certificateDigest
}
