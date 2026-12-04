// C-callable shim over CryptoKit's Secure Enclave ML-DSA-65 keys (macOS 26+).
//
// The private key is generated inside the Secure Enclave and never leaves it.
// `dataRepresentation` is an opaque handle that only this device's enclave can
// use, so it can be kept in an ordinary file and needs no keychain entitlement.
//
// Every function returns 0 on success and writes its result to `out`. On
// failure it returns 1 and writes the error text to `out` instead. Either way
// the buffer is malloc'd; free it with pqse_free.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

private struct Unavailable: Error, CustomStringConvertible {
    let description: String
}

private func emit(
    _ data: Data,
    _ out: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>,
    _ outLen: UnsafeMutablePointer<Int>
) {
    guard let raw = malloc(max(data.count, 1)) else {
        out.pointee = nil
        outLen.pointee = 0
        return
    }
    let buffer = raw.assumingMemoryBound(to: UInt8.self)
    data.copyBytes(to: buffer, count: data.count)
    out.pointee = buffer
    outLen.pointee = data.count
}

/// Runs `body` and hands its result, or the error it threw, to the caller.
private func run(
    _ out: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>,
    _ outLen: UnsafeMutablePointer<Int>,
    _ body: () throws -> Data
) -> Int32 {
    do {
        guard SecureEnclave.isAvailable else {
            throw Unavailable(description: "this Mac has no Secure Enclave")
        }
        let data = try body()
        emit(data, out, outLen)
        return 0
    } catch {
        emit(Data(String(describing: error).utf8), out, outLen)
        return 1
    }
}

private func accessControl(biometry: Bool) throws -> SecAccessControl {
    var error: Unmanaged<CFError>?
    let flags: SecAccessControlCreateFlags = biometry ? [.privateKeyUsage, .biometryCurrentSet] : [.privateKeyUsage]
    guard
        let control = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error)
    else {
        throw error!.takeRetainedValue() as Error
    }
    return control
}

@available(macOS 26.0, *)
private func load(_ blob: UnsafePointer<UInt8>, _ blobLen: Int) throws -> SecureEnclave.MLDSA65.PrivateKey {
    try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: Data(bytes: blob, count: blobLen))
}

private let tooOld = Unavailable(description: "Secure Enclave ML-DSA keys need macOS 26 or newer")

@_cdecl("pqse_free")
public func pqse_free(_ pointer: UnsafeMutablePointer<UInt8>?) {
    free(pointer)
}

/// Creates an ML-DSA-65 key in the Secure Enclave and returns its opaque handle.
@_cdecl("pqse_mldsa65_create")
public func pqse_mldsa65_create(
    _ biometry: Bool,
    _ out: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>,
    _ outLen: UnsafeMutablePointer<Int>
) -> Int32 {
    run(out, outLen) {
        guard #available(macOS 26.0, *) else { throw tooOld }
        return try SecureEnclave.MLDSA65.PrivateKey(accessControl: accessControl(biometry: biometry))
            .dataRepresentation
    }
}

/// Returns the standard 1952-byte public key for a handle.
@_cdecl("pqse_mldsa65_public_key")
public func pqse_mldsa65_public_key(
    _ blob: UnsafePointer<UInt8>,
    _ blobLen: Int,
    _ out: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>,
    _ outLen: UnsafeMutablePointer<Int>
) -> Int32 {
    run(out, outLen) {
        guard #available(macOS 26.0, *) else { throw tooOld }
        return try load(blob, blobLen).publicKey.rawRepresentation
    }
}

/// Signs `msg` inside the enclave: pure ML-DSA with an empty context, which is
/// what MLDSA65Verifier.sol checks.
@_cdecl("pqse_mldsa65_sign")
public func pqse_mldsa65_sign(
    _ blob: UnsafePointer<UInt8>,
    _ blobLen: Int,
    _ msg: UnsafePointer<UInt8>,
    _ msgLen: Int,
    _ out: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>,
    _ outLen: UnsafeMutablePointer<Int>
) -> Int32 {
    run(out, outLen) {
        guard #available(macOS 26.0, *) else { throw tooOld }
        return try load(blob, blobLen).signature(for: Data(bytes: msg, count: msgLen))
    }
}
