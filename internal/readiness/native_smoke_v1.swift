import Darwin
import Foundation

let successToken = "MACEMU_NATIVE_SMOKE_V1_OK\n"
let fileContents = Data("macemu-native-smoke-v1\n".utf8)

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    Darwin.exit(1)
}

guard CommandLine.arguments.count == 2 else {
    fail("expected exactly one run-owned directory argument")
}

let runDirectory = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
let fileURL = runDirectory.appendingPathComponent(".macemu-native-smoke-v1", isDirectory: false)
let descriptor = fileURL.path.withCString {
    Darwin.open($0, O_WRONLY | O_CREAT | O_EXCL, mode_t(0o600))
}
guard descriptor >= 0 else {
    fail("exclusive file creation failed: \(String(cString: strerror(errno)))")
}

var descriptorOpen = true
defer {
    if descriptorOpen {
        _ = Darwin.close(descriptor)
    }
}

var offset = 0
while offset < fileContents.count {
    let written = fileContents.withUnsafeBytes { rawBytes -> Int in
        guard let baseAddress = rawBytes.baseAddress else { return -1 }
        return Darwin.write(descriptor, baseAddress.advanced(by: offset), fileContents.count - offset)
    }
    if written < 0 {
        if errno == EINTR { continue }
        fail("file write failed: \(String(cString: strerror(errno)))")
    }
    if written == 0 {
        fail("file write made no progress")
    }
    offset += written
}
if Darwin.fsync(descriptor) != 0 {
    fail("file sync failed: \(String(cString: strerror(errno)))")
}
if Darwin.close(descriptor) != 0 {
    descriptorOpen = false
    fail("file close failed: \(String(cString: strerror(errno)))")
}
descriptorOpen = false

let readBack: Data
do {
    readBack = try Data(contentsOf: fileURL)
} catch {
    fail("file read failed: \(error)")
}
guard readBack == fileContents else {
    fail("file contents did not match")
}
do {
    try FileManager.default.removeItem(at: fileURL)
} catch {
    fail("file removal failed: \(error)")
}

FileHandle.standardOutput.write(Data(successToken.utf8))
