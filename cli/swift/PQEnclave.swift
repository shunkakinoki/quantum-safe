// C-callable shim over CryptoKit's Secure Enclave ML-DSA-65 keys (macOS 26+).
//
// STATUS: DRAFT, NOT YET COMPILED OR RUN. Written without access to a macOS
// toolchain, from Apple's CryptoKit documentation. Expect to fix build errors.
//
// The private key is generated inside the Secure Enclave and never leaves it.
// `dataRepresentation` is an opaque handle that only this device's enclave can
// use, so it can be kept in an ordinary file and needs no keychain entitlement.
//
// Every function returns 0 on success. Results are malloc'd; free them with
// pqse_free.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

private func emit(
    _ data: Data,
    _ out: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>,
    _ outLen: UnsafeMutablePointer<Int>
) -> Int32 {
    guard let raw = malloc(max(data.count, 1)) else { return 3 }
    let buffer = raw.assumingMemoryBound(to: UInt8.self)
    data.copyBytes(to: buffer, count: data.count)
    out.pointee = buffer
    outLen.pointee = data.count
    return 0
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
    guard #available(macOS 26.0, *) else { return 2 }
    do {
        let key = try SecureEnclave.MLDSA65.PrivateKey(accessControl: accessControl(biometry: biometry))
        return emit(key.dataRepresentation, out, outLen)
    } catch {
        return 1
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
    guard #available(macOS 26.0, *) else { return 2 }
    do {
        let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: Data(bytes: blob, count: blobLen))
        return emit(key.publicKey.rawRepresentation, out, outLen)
    } catch {
        return 1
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
    guard #available(macOS 26.0, *) else { return 2 }
    do {
        let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: Data(bytes: blob, count: blobLen))
        let signature = try key.signature(for: Data(bytes: msg, count: msgLen))
        return emit(signature, out, outLen)
    } catch {
        return 1
    }
}
