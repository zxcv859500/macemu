private let successToken = "MACEMU_NATIVE_SMOKE_V1_OK\n"
private let fileContents = Array("macemu-native-smoke-v1\n".utf8)

private let eintr: Int32 = 4

@_silgen_name("mkstemp")
private func posixMkstemp(_ template: UnsafeMutablePointer<CChar>) -> Int32

@_silgen_name("read")
private func posixRead(_ descriptor: Int32, _ buffer: UnsafeMutableRawPointer, _ count: UInt) -> Int

@_silgen_name("write")
private func posixWrite(_ descriptor: Int32, _ buffer: UnsafeRawPointer, _ count: UInt) -> Int

@_silgen_name("close")
private func posixClose(_ descriptor: Int32) -> Int32

@_silgen_name("fsync")
private func posixFsync(_ descriptor: Int32) -> Int32

@_silgen_name("unlink")
private func posixUnlink(_ path: UnsafePointer<CChar>) -> Int32

@_silgen_name("lseek")
private func posixLseek(_ descriptor: Int32, _ offset: Int64, _ whence: Int32) -> Int64

@_silgen_name("__error")
private func posixErrno() -> UnsafeMutablePointer<Int32>

@_silgen_name("strerror")
private func posixStrerror(_ error: Int32) -> UnsafePointer<CChar>

@_silgen_name("exit")
private func posixExit(_ status: Int32) -> Never

private func fail(_ message: String) -> Never {
    let bytes = Array((message + "\n").utf8)
    _ = writeAll(2, bytes)
    posixExit(1)
}

private func writeAll(_ descriptor: Int32, _ bytes: [UInt8]) -> Bool {
    var offset = 0
    while offset < bytes.count {
        let written = bytes.withUnsafeBufferPointer { buffer -> Int in
            guard let baseAddress = buffer.baseAddress else { return -1 }
            let raw = UnsafeRawPointer(baseAddress.advanced(by: offset))
            return posixWrite(descriptor, raw, UInt(bytes.count - offset))
        }
        if written < 0 {
            if posixErrno().pointee == eintr { continue }
            return false
        }
        if written == 0 { return false }
        offset += written
    }
    return true
}

private func readAll(_ descriptor: Int32) -> [UInt8]? {
    var result = [UInt8]()
    var buffer = [UInt8](repeating: 0, count: 4096)
    while true {
        let count = buffer.withUnsafeMutableBufferPointer { bytes -> Int in
            guard let baseAddress = bytes.baseAddress else { return -1 }
            return posixRead(descriptor, UnsafeMutableRawPointer(baseAddress), UInt(bytes.count))
        }
        if count < 0 {
            if posixErrno().pointee == eintr { continue }
            return nil
        }
        if count == 0 { return result }
        result.append(contentsOf: buffer.prefix(count))
    }
}

private func unlinkFile(_ path: [CChar]) -> Int32 {
    path.withUnsafeBufferPointer { buffer in
        guard let baseAddress = buffer.baseAddress else { return -1 }
        return posixUnlink(UnsafePointer(baseAddress))
    }
}

guard CommandLine.arguments.count == 2 else {
    fail("expected exactly one run-owned directory argument")
}

var filePath = Array((CommandLine.arguments[1] + "/.macemu-native-smoke-v1-XXXXXX").utf8CString)
let descriptor = filePath.withUnsafeMutableBufferPointer { buffer -> Int32 in
    guard let baseAddress = buffer.baseAddress else { return -1 }
    return posixMkstemp(baseAddress)
}
guard descriptor >= 0 else {
    fail("exclusive file creation failed: \(String(cString: posixStrerror(posixErrno().pointee)))")
}
guard writeAll(descriptor, fileContents) else {
    let error = String(cString: posixStrerror(posixErrno().pointee))
    _ = posixClose(descriptor)
    _ = unlinkFile(filePath)
    fail("file write failed: \(error)")
}
if posixFsync(descriptor) != 0 {
    let error = String(cString: posixStrerror(posixErrno().pointee))
    _ = posixClose(descriptor)
    _ = unlinkFile(filePath)
    fail("file sync failed: \(error)")
}
if posixLseek(descriptor, 0, 0) != 0 {
    let error = String(cString: posixStrerror(posixErrno().pointee))
    _ = posixClose(descriptor)
    _ = unlinkFile(filePath)
    fail("file seek for read failed: \(error)")
}
let readBack = readAll(descriptor)
if posixClose(descriptor) != 0 {
    let error = String(cString: posixStrerror(posixErrno().pointee))
    _ = unlinkFile(filePath)
    fail("file close after read failed: \(error)")
}
guard let readBack, readBack == fileContents else {
    _ = unlinkFile(filePath)
    fail("file contents did not match")
}
if unlinkFile(filePath) != 0 {
    fail("file removal failed: \(String(cString: posixStrerror(posixErrno().pointee)))")
}
guard writeAll(1, Array(successToken.utf8)) else {
    fail("success output write failed: \(String(cString: posixStrerror(posixErrno().pointee)))")
}
