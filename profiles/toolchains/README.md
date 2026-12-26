# Swift 6.2.4 macOS toolchain input

[`swift-6.2.4.macos.json`](swift-6.2.4.macos.json) is a provisioning manifest for the Swift Open Source Xcode Toolchain release published by Swift.org. It pins the direct HTTPS artifact's byte length and SHA-256, the installer receipt identifier and version, and the Developer ID Installer Team ID. The URL is reachable without an Apple Account. The installed toolchain is placed at `/Library/Developer/Toolchains/swift-6.2.4-RELEASE.xctoolchain` and has identifier `org.swift.624202602241a`.

The package's XAR metadata identifies `installKBytes="6228039"` (6,377,511,936 bytes installed), allows macOS 10.11 or later, and lists both `x86_64` and `arm64` host architectures. The embedded installer certificate subject is `Developer ID Installer: Swift Open Source (V9AUD2URP3)`, issued by Apple's Developer ID Certification Authority; its validity ended on 2027-02-01 UTC. The installer on the guest still checks Gatekeeper trust before installation. The native-smoke probe prefers toolchain identifier `org.swift.624202602241a` when `xcrun` can find it, records which toolchain it selected, and falls back to the default `xcrun` toolchain when the package is absent.

The complete XAR payload was also scanned by [`scripts/inspect-swift-toolchain-sdk.py`](../../scripts/inspect-swift-toolchain-sdk.py) using a conditional HTTP range read, without saving the package. The 6,465-entry CPIO payload contains the expected Swift bundle but no `.sdk` path or `SDKs` directory. Installing this compiler package alone therefore does not supply a macOS SDK. A separate SDK source must be pinned and validated before the native-smoke route can be considered provisioned.

Verify the exact remote body without creating a package file:

```sh
python3 scripts/verify-swift-toolchain-pin.py
```

The Swift compiler package does not provide a matching macOS SDK. Cloud streams only the required compiler/runtime, macOS modules, and metadata from pinned packages, verifies package digests, and avoids materializing multi-gigabyte installer footprints. Swift 6.2.4 with SDK 15.5 was incompatible with the macOS 14.6 guest: the SDK interfaces were built with Swift 5.10 and the compiler could not load the binary Swift modules. The compatible official package pair is Swift 5.10 from Apple CLT 15.3 and SDK 14.4. Guest-side compiler version checks passed in that historical pairing experiment; D-296 later records a successful fixed-profile Swift build/run with matched Apple CLT 16.4 and SDK 15.5. Selected files stage on a 2 GiB guest APFS RAM disk.

## Apple macOS 15.5 SDK

[`apple-macos15.5-sdk.json`](apple-macos15.5-sdk.json) pins the SDK package from Apple Software Update catalog product `082-41241`, alongside the exact catalog, distribution, package metadata, package digest, receipt ID/version, and signing certificate fingerprints. The package URL is directly reachable over HTTPS without an Apple Account. It is a 58,513,026-byte compressed package with a declared install footprint of 663,132 KB.

The package contains `MacOSX15.5.sdk`, supports arm64, and lists macOS 14.6 as a valid deployment target (minimum 10.13). The package is signed by Apple's Software Update certificate rather than a Developer ID Installer Team ID. The verifier validates the catalog's XAR TOC digest, RSA signature and Apple certificate chain, the package receipt metadata, and SDK archive settings before the installer integration may use it.

Verify the pinned source and package using temporary scratch storage (the package is not installed):

```sh
python3 scripts/verify-apple-sdk-package.py --scratch-dir /dev/shm
```

`--self-test` runs only local parser fixtures. The full verifier needs `openssl` and network access to the four pinned Apple hosts. Successful source verification does not establish guest installation, `xcrun` discovery, compilation, or Apple image-use authorization.

## Apple macOS 14.4 SDK

[`apple-macos14.4-sdk.json`](apple-macos14.4-sdk.json) pins the SDK package from Apple Software Update catalog product `052-59890`, including its package metadata, catalog XAR digest, receipt, signer chain, payload offsets, and SDK settings. The package is 59,320,979 bytes and installs a 624,862 KB SDK. Its distribution supports macOS 14.0 through versions before 15.4; `MacOSX14.4.sdk` supports arm64 and a 14.4 deployment target.

The profile was checked against Apple's live catalog and package metadata. The verifier confirmed the complete package SHA-256, XAR RSA signature and Apple certificate chain, and SDK payload counts (47,382 CPIO entries; 47,376 SDK entries; 617,720,416 file bytes). It uses temporary scratch storage and removes the package after verification.

```sh
python3 scripts/verify-apple-sdk-package.py --profile profiles/toolchains/apple-macos14.4-sdk.json --scratch-dir /run/codex-browser-auth
python3 scripts/stream-macos-sdk-subset.py --profile profiles/toolchains/apple-macos14.4-sdk.json
python3 scripts/stream-apple-cltools-subset.py --profile profiles/toolchains/apple-cltools-swift-5.10-macos14.4.json
```

The streamers emit only selected files as gzip tar to stdout for SSH extraction inside the guest. The full SDK or CLT package is not retained by the streaming path.

## Combined native-smoke provisioning profile

[`native-smoke-macos14.6.json`](native-smoke-macos14.6.json) combines the pinned Swift 6.2.4 compiler and Apple macOS 15.5 SDK artifacts into one package-only provisioning plan for the existing macOS 14.6 native-smoke target. Each download is pinned by exact byte length and SHA-256. The Swift package uses its Developer ID Team ID; the Apple SDK package pins the SHA-256 fingerprint of its XAR signer certificate. The guest installer independently requires Gatekeeper-trusted package signatures and exact receipt IDs and versions.

The conventional `native-smoke-macos14.6.json` installer plan still pins Swift 6.2.4 plus SDK 15.5 and is not the current Cloud route. Cloud qualification uses [`apple-cltools-swift-6.1.2-macos15.5.json`](apple-cltools-swift-6.1.2-macos15.5.json) and [`apple-macos15.5-sdk.json`](apple-macos15.5-sdk.json), selectively streamed into guest RAM without storing the installers. This matched CLT/SDK pair has now supported an actual Apple Clang 17 build/run and a corrected fixed Swift native-smoke ARM64 build/run in macOS 14.6.1. The Swift source avoids the incompatible SDK `Darwin` import and passes an explicit `-module-cache-path`; with the matching staged compiler and SDK paths, the warm compile completed in 21.96 seconds. A populated cache did not transfer to a later compile using the standard SDK path, so exact production-path cache preparation and managed readiness remain open. The selected CLT tree has no `usr/bin/xcrun`, so the Cloud guest probe has a pinned direct `swiftc` route. See D-296 and the current [implementation progress](../../docs/PROGRESS.md).

[`native-smoke-macos14.6-clt-6.1.2.json`](native-smoke-macos14.6-clt-6.1.2.json) pins the signed Apple CLT 16.4 Executables package and SDK 15.5 package by HTTPS URL, byte length, SHA-256, receipt ID/version, and Apple Software Update signer certificate. This full-installer plan remains an unqualified alternative: its 774,205,577-byte payload cannot be buffered on the measured executor (about 20 MiB overlay and 248 MiB `/dev/shm` free), and the CLT installer declares about 3.12 GiB of installed files. Managed Cloud runs should use the stream-only [`native-smoke-cloud-range-v1.json`](native-smoke-cloud-range-v1.json) and direct authenticated range-stream route described in D-298. SPEC readiness budgets remain 300 seconds per attempt and 600 seconds total. The root guest bootstrap and end-to-end managed path still need Cloud qualification; see the current [implementation progress](../../docs/PROGRESS.md).

[`native-smoke-cloud-range-v1.json`](native-smoke-cloud-range-v1.json) selects that matched toolchain through `StreamAppleToolchain`: the pinned host-side streamers read the Apple packages by conditional HTTP ranges and pipe the verified gzip tar directly over strict SSH into `/Volumes/MacEmuBuild`. The manifest contains no installer artifacts and reserves no host download storage. The guest marker must match both the Apple package digest and the observed selected-tree digest before cache prewarm starts. Existing passing toolchains are probed and reused before any storage mode is changed. When new toolchain files must be provisioned, Cloud uses the bounded 2 GiB guest RAM disk only if at least 6 GiB of host memory remains available; otherwise it selects the persistent 2 GiB APFS sparse image on the guest root. The guest recreates RAM-backed volumes at startup and re-streams their selected files when required. Both modes retain the same mount path and 2 GiB guest-side bound; the adaptive path still requires end-to-end Cloud verification.

`scripts/run-native-smoke-macos.sh` is an optional Apple Silicon comparison harness; its host architecture guard is not a Cloud gate. Cloud acceptance must run the same pinned Swift toolchain, SDK path/version, fixed source digest, arm64 target, file-I/O assertions, and exact output inside the macOS guest. A compiler version query or cross-compile alone is not native-smoke evidence.
