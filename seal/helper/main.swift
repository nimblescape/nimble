// nimble-enclave is the Secure Enclave helper of nimble (Go package seal, enclavehelper.go).
// It makes and uses the post-quantum ssh keys of type ssh-mldsa87-p384. The ML-DSA-87 key is
// in the Secure Enclave. The P-384 key is sealed for a P-256 key of the Secure Enclave and is
// opened only inside this process, for one signature.
//
// nimble compiles this file on the Mac with swiftc and signs the result ad hoc. It needs
// macOS 26 or later: the Secure Enclave keys for ML-DSA came with it.
//
// The helper reads one request as JSON on stdin and writes one answer as JSON on stdout.
// Every byte field is base64. Exit status 0: the answer holds the result. Exit status 1: the
// answer holds "error".
//
//   {"op":"create"}
//     -> {"mldsaKey", "mldsaPublic", "sealerKey", "sealedP384", "p384Public"}
//        No Touch ID. The keys are new. mldsaKey and sealerKey are the Secure Enclave's
//        encrypted handles of its keys: they work only on this Mac.
//   {"op":"sign", "reason", the five fields of create, "message", "context"}
//     -> {"mldsaSignature", "p384Signature"}
//        Touch ID asks once, with reason as its text. ML-DSA-87 signs message with context.
//        P-384 signs message (ECDSA over SHA-384); p384Signature is r || s, 48 bytes each.
//
// The seal of the P-384 key: an ephemeral P-256 key agrees a secret with the sealer key.
// HKDF-SHA256 derives an AES-256-GCM key from it, with salt = ephemeral point || sealer point
// and info = "nimble-enclave p384 seal v1". The additional data is
// "nimble-enclave ssh-mldsa87-p384 v1" || mldsaPublic || p384Public. sealedP384 is
// ephemeral point (65 bytes) || nonce || ciphertext of the 48-byte scalar || tag.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

struct Failure: Error {
    let message: String
}

struct Request: Decodable {
    let op: String
    var reason: String?
    var mldsaKey: Data?
    var mldsaPublic: Data?
    var sealerKey: Data?
    var sealedP384: Data?
    var p384Public: Data?
    var message: Data?
    var context: Data?
}

let pointSize = 65 // an uncompressed P-256 point

// Every use of a key asks for Touch ID. A key does not leave this Mac.
func accessControl() throws -> SecAccessControl {
    var error: Unmanaged<CFError>?
    guard let control = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryAny], &error)
    else {
        throw error?.takeRetainedValue() ?? Failure(message: "no access control for the key")
    }
    return control
}

func sealData(_ mldsaPublic: Data, _ p384Public: Data) -> Data {
    var data = Data("nimble-enclave ssh-mldsa87-p384 v1".utf8)
    data.append(mldsaPublic)
    data.append(p384Public)
    return data
}

func sealKey(_ secret: SharedSecret, ephemeral: Data, sealer: Data) -> SymmetricKey {
    secret.hkdfDerivedSymmetricKey(
        using: SHA256.self, salt: ephemeral + sealer,
        sharedInfo: Data("nimble-enclave p384 seal v1".utf8), outputByteCount: 32)
}

func create() throws -> [String: Data] {
    guard SecureEnclave.isAvailable else {
        throw Failure(message: "this Mac has no Secure Enclave")
    }
    let control = try accessControl()
    let mldsa = try SecureEnclave.MLDSA87.PrivateKey(accessControl: control)
    let sealer = try SecureEnclave.P256.KeyAgreement.PrivateKey(
        compactRepresentable: false, accessControl: control)
    let p384 = P384.Signing.PrivateKey()
    let mldsaPublic = mldsa.publicKey.rawRepresentation
    let p384Public = p384.publicKey.x963Representation

    let ephemeral = P256.KeyAgreement.PrivateKey()
    let ephemeralPoint = ephemeral.publicKey.x963Representation
    let secret = try ephemeral.sharedSecretFromKeyAgreement(with: sealer.publicKey)
    let key = sealKey(secret, ephemeral: ephemeralPoint, sealer: sealer.publicKey.x963Representation)
    let box = try AES.GCM.seal(
        p384.rawRepresentation, using: key, authenticating: sealData(mldsaPublic, p384Public))
    guard let combined = box.combined else {
        throw Failure(message: "AES-GCM returned no sealed box")
    }
    return [
        "mldsaKey": mldsa.dataRepresentation,
        "mldsaPublic": mldsaPublic,
        "sealerKey": sealer.dataRepresentation,
        "sealedP384": ephemeralPoint + combined,
        "p384Public": p384Public,
    ]
}

func sign(_ request: Request) async throws -> [String: Data] {
    guard let reason = request.reason, !reason.isEmpty,
        let mldsaKey = request.mldsaKey, let mldsaPublic = request.mldsaPublic,
        let sealerKey = request.sealerKey, let sealed = request.sealedP384,
        let p384Public = request.p384Public, let message = request.message,
        let context = request.context, sealed.count > pointSize
    else {
        throw Failure(message: "malformed sign request")
    }
    // One Touch ID for both keys: the evaluated context authorizes each use below.
    let auth = LAContext()
    auth.localizedReason = reason
    _ = try await auth.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)

    let mldsa = try SecureEnclave.MLDSA87.PrivateKey(
        dataRepresentation: mldsaKey, authenticationContext: auth)
    guard mldsa.publicKey.rawRepresentation == mldsaPublic else {
        throw Failure(message: "the Secure Enclave key does not match the public key")
    }
    let sealer = try SecureEnclave.P256.KeyAgreement.PrivateKey(
        dataRepresentation: sealerKey, authenticationContext: auth)
    let ephemeralPoint = Data(sealed.prefix(pointSize))
    let secret = try sealer.sharedSecretFromKeyAgreement(
        with: P256.KeyAgreement.PublicKey(x963Representation: ephemeralPoint))
    let key = sealKey(secret, ephemeral: ephemeralPoint, sealer: sealer.publicKey.x963Representation)
    let box = try AES.GCM.SealedBox(combined: Data(sealed.dropFirst(pointSize)))
    var scalar = try AES.GCM.open(box, using: key, authenticating: sealData(mldsaPublic, p384Public))
    defer { scalar.resetBytes(in: 0..<scalar.count) }
    let p384 = try P384.Signing.PrivateKey(rawRepresentation: scalar)
    guard p384.publicKey.x963Representation == p384Public else {
        throw Failure(message: "the sealed P-384 key does not match the public key")
    }
    return [
        "mldsaSignature": try mldsa.signature(for: message, context: context),
        "p384Signature": try p384.signature(for: message).rawRepresentation,
    ]
}

let input = FileHandle.standardInput.readDataToEndOfFile()
do {
    let request = try JSONDecoder().decode(Request.self, from: input)
    let answer: [String: Data]
    switch request.op {
    case "create":
        answer = try create()
    case "sign":
        answer = try await sign(request)
    default:
        throw Failure(message: "unknown request \(request.op)")
    }
    FileHandle.standardOutput.write(try JSONEncoder().encode(answer))
    exit(0)
} catch {
    let message = (error as? Failure)?.message ?? error.localizedDescription
    FileHandle.standardOutput.write((try? JSONEncoder().encode(["error": message])) ?? Data())
    exit(1)
}
