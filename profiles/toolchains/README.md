# Swift 6.2.4 macOS toolchain input

[`swift-6.2.4.macos.json`](swift-6.2.4.macos.json) is a provisioning manifest for the Swift Open Source Xcode Toolchain release published by Swift.org. It pins the direct HTTPS artifact's byte length and SHA-256, the installer receipt identifier and version, and the Developer ID Installer Team ID. The URL is reachable without an Apple Account. The installed toolchain is placed at `/Library/Developer/Toolchains/swift-6.2.4-RELEASE.xctoolchain` and has identifier `org.swift.624202602241a`.

The package's XAR metadata identifies `installKBytes="6228039"` (6,377,511,936 bytes installed), allows macOS 10.11 or later, and lists both `x86_64` and `arm64` host architectures. The embedded installer certificate subject is `Developer ID Installer: Swift Open Source (V9AUD2URP3)`, issued by Apple's Developer ID Certification Authority; its validity ended on 2027-02-01 UTC. The installer on the guest still checks Gatekeeper trust before installation. The native-smoke probe prefers toolchain identifier `org.swift.624202602241a` when `xcrun` can find it, records which toolchain it selected, and falls back to the default `xcrun` toolchain when the package is absent.

The complete XAR payload was also scanned by [`scripts/inspect-swift-toolchain-sdk.py`](../../scripts/inspect-swift-toolchain-sdk.py) using a conditional HTTP range read, without saving the package. The 6,465-entry CPIO payload contains the expected Swift bundle but no `.sdk` path or `SDKs` directory. Installing this compiler package alone therefore does not supply a macOS SDK. A separate SDK source must be pinned and validated before the native-smoke route can be considered provisioned.

Verify the exact remote body without creating a package file:

```sh
python3 scripts/verify-swift-toolchain-pin.py
```

The Swift compiler package does not establish that a matching macOS SDK or Xcode Command Line Tools are present. Native smoke still records and checks the SDK through `xcrun`; no compiler, SDK, or package installation has been run in this Cloud Linux environment. The 6.38 GB installed footprint also needs to fit the guest's writable root and the host's full restore/storage budget. This input profile makes no claim about Apple image-use authorization.

## Apple macOS 15.5 SDK

[`apple-macos15.5-sdk.json`](apple-macos15.5-sdk.json) pins the SDK package from Apple Software Update catalog product `082-41241`, alongside the exact catalog, distribution, package metadata, package digest, receipt ID/version, and signing certificate fingerprints. The package URL is directly reachable over HTTPS without an Apple Account. It is a 58,513,026-byte compressed package with a declared install footprint of 663,132 KB.

The package contains `MacOSX15.5.sdk`, supports arm64, and lists macOS 14.6 as a valid deployment target (minimum 10.13). The package is signed by Apple's Software Update certificate rather than a Developer ID Installer Team ID. The verifier validates the catalog's XAR TOC digest, RSA signature and Apple certificate chain, the package receipt metadata, and SDK archive settings before the installer integration may use it.

Verify the pinned source and package using temporary scratch storage (the package is not installed):

```sh
python3 scripts/verify-apple-sdk-package.py --scratch-dir /dev/shm
```

`--self-test` runs only local parser fixtures. The full verifier needs `openssl` and network access to the four pinned Apple hosts. Successful source verification does not establish guest installation, `xcrun` discovery, compilation, or Apple image-use authorization.

## Combined native-smoke provisioning profile

[`native-smoke-macos14.6.json`](native-smoke-macos14.6.json) combines the pinned Swift 6.2.4 compiler and Apple macOS 15.5 SDK artifacts into one package-only provisioning plan for the existing macOS 14.6 native-smoke target. Each download is pinned by exact byte length and SHA-256. The Swift package uses its Developer ID Team ID; the Apple SDK package pins the SHA-256 fingerprint of its XAR signer certificate. The guest installer independently requires Gatekeeper-trusted package signatures and exact receipt IDs and versions.

The plan downloads about 1.73 GB and declares the two signed installer actions. It can be passed to `macemu vm start --provisioning-manifest ...`; actual package installation and `xcrun` discovery still require a booted macOS guest and have not run in Cloud Linux.

After installing the plan, `scripts/run-native-smoke-macos.sh` is the local Apple Silicon acceptance probe. It prefers Swift toolchain `org.swift.624202602241a` when available, checks the installed SDK at `/Library/Developer/CommandLineTools/SDKs/MacOSX15.5.sdk` is version 15.5, compiles with that exact SDK path, and validates the ARM64 executable's file-I/O assertions and output. The guest native-smoke probe uses the same pinned SDK path and readiness checks.
