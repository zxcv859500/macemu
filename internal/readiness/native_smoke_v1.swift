import Darwin

let successToken = "MACEMU_NATIVE_SMOKE_V1_OK\n"
let fileContents = Array("macemu-native-smoke-v1\n".utf8)

func fail(_ message: String) -> Never {
    let bytes = Array((message + "\n").utf8)
    _ = writeAll(STDERR_FILENO, bytes)
    Darwin.exit(1)
}

func writeAll(_ descriptor: Int32, _ bytes: [UInt8]) -> Bool {
    var offset = 0
    while offset < bytes.count {
        let written = bytes.withUnsafeBufferPointer { buffer -> Int in
            guard let baseAddress = buffer.baseAddress else { return -1 }
            return Darwin.write(descriptor, baseAddress.advanced(by: offset), bytes.count - offset)
        }
        if written < 0 {
            if errno == EINTR { continue }
            return false
        }
        if written == 0 { return false }
        offset += written
    }
    return true
}

func readAll(_ descriptor: Int32) -> [UInt8]? {
    var result = [UInt8]()
    var buffer = [UInt8](repeating: 0, count: 4096)
    while true {
        let count = buffer.withUnsafeMutableBufferPointer { bytes -> Int in
            guard let baseAddress = bytes.baseAddress else { return -1 }
            return Darwin.read(descriptor, baseAddress, bytes.count)
        }
        if count < 0 {
            if errno == EINTR { continue }
            return nil
        }
        if count == 0 { return result }
        result.append(contentsOf: buffer.prefix(count))
    }
}

guard CommandLine.arguments.count == 2 else {
    fail("expected exactly one run-owned directory argument")
}

let filePath = CommandLine.arguments[1] + "/.macemu-native-smoke-v1"
let descriptor = filePath.withCString {
    Darwin.open($0, O_WRONLY | O_CREAT | O_EXCL, mode_t(0o600))
}
guard descriptor >= 0 else {
    fail("exclusive file creation failed: \(String(cString: strerror(errno)))")
}
guard writeAll(descriptor, fileContents) else {
    _ = Darwin.close(descriptor)
    fail("file write failed: \(String(cString: strerror(errno)))")
}
if Darwin.fsync(descriptor) != 0 {
    _ = Darwin.close(descriptor)
    fail("file sync failed: \(String(cString: strerror(errno)))")
}
if Darwin.close(descriptor) != 0 {
    fail("file close failed: \(String(cString: strerror(errno)))")
}

let readDescriptor = filePath.withCString { Darwin.open($0, O_RDONLY) }
guard readDescriptor >= 0 else {
    fail("file open for read failed: \(String(cString: strerror(errno)))")
}
let readBack = readAll(readDescriptor)
if Darwin.close(readDescriptor) != 0 {
    fail("file close after read failed: \(String(cString: strerror(errno)))")
}
guard let readBack, readBack == fileContents else {
    fail("file contents did not match")
}
if filePath.withCString({ Darwin.unlink($0) }) != 0 {
    fail("file removal failed: \(String(cString: strerror(errno)))")
}
guard writeAll(STDOUT_FILENO, Array(successToken.utf8)) else {
    fail("success output write failed: \(String(cString: strerror(errno)))")
}
