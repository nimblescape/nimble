// nimble-enclave is the Secure Enclave helper of nimble (Go package seal, enclavehelper.go).
// It makes and uses two kinds of post-quantum keys:
//
//   - the ssh keys of type ssh-mldsa87-p384: the ML-DSA-87 key is in the Secure Enclave;
//   - the sealing keys of nimble token (ML-KEM-1024 + P-384): the ML-KEM-1024 key is in the
//     Secure Enclave.
//
// The P-384 key of both is sealed for a P-256 key of the Secure Enclave and is opened inside
// this process, for one use. Only the request sign-unseal gives it out: to the caller, for one
// signature of its own.
//
// nimble compiles this file on the Mac with swiftc and signs the result ad hoc. It needs
// macOS 26 or later: the Secure Enclave keys for ML-DSA and ML-KEM came with it.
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
//   {"op":"sign-unseal", "reason", the five fields of create, "message", "context"}
//     -> {"mldsaSignature", "p384Key"}
//        Touch ID asks once, with reason as its text. ML-DSA-87 signs message with context,
//        as in sign. p384Key is the opened P-384 key (its 48-byte scalar), checked against
//        p384Public: the caller signs with it itself and clears it. The helper makes no
//        P-384 signature and clears its own copy.
//   {"op":"create-seal"}
//     -> {"kemKey", "kemPublic", "sealerKey", "sealedP384", "p384Public"}
//        No Touch ID. The keys are new. kemKey and sealerKey work only on this Mac.
//   {"op":"decapsulate", "reason", the five fields of create-seal, "ciphertext", "peer"}
//     -> {"kemShared", "p384Shared"}
//        Touch ID asks once, with reason as its text. kemShared is the ML-KEM-1024 shared
//        secret of ciphertext (32 bytes). p384Shared is the P-384 key agreement with the
//        uncompressed point peer: its x coordinate (48 bytes).
//
// The seal of the P-384 key: an ephemeral P-256 key agrees a secret with the sealer key.
// HKDF-SHA256 derives an AES-256-GCM key from it, with salt = ephemeral point || sealer point
// and info = "nimble-enclave p384 seal v1". The additional data is the kind of the key,
// "nimble-enclave ssh-mldsa87-p384 v1" or "nimble-enclave seal mlkem1024-p384 v1", followed by
// the public key of the Secure Enclave (mldsaPublic or kemPublic) and p384Public. sealedP384
// is ephemeral point (65 bytes) || nonce || ciphertext of the 48-byte scalar || tag.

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
    var kemKey: Data?
    var kemPublic: Data?
    var ciphertext: Data?
    var peer: Data?
}

let sshKind = "nimble-enclave ssh-mldsa87-p384 v1"
let sealKind = "nimble-enclave seal mlkem1024-p384 v1"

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

func sealData(_ kind: String, _ enclavePublic: Data, _ p384Public: Data) -> Data {
    var data = Data(kind.utf8)
    data.append(enclavePublic)
    data.append(p384Public)
    return data
}

func sealKey(_ secret: SharedSecret, ephemeral: Data, sealer: Data) -> SymmetricKey {
    secret.hkdfDerivedSymmetricKey(
        using: SHA256.self, salt: ephemeral + sealer,
        sharedInfo: Data("nimble-enclave p384 seal v1".utf8), outputByteCount: 32)
}

// seal encrypts the P-384 scalar for the sealer key. No Touch ID: only its public key.
func seal(_ scalar: Data, for sealer: SecureEnclave.P256.KeyAgreement.PrivateKey, _ data: Data) throws -> Data {
    let ephemeral = P256.KeyAgreement.PrivateKey()
    let ephemeralPoint = ephemeral.publicKey.x963Representation
    let secret = try ephemeral.sharedSecretFromKeyAgreement(with: sealer.publicKey)
    let key = sealKey(secret, ephemeral: ephemeralPoint, sealer: sealer.publicKey.x963Representation)
    let box = try AES.GCM.seal(scalar, using: key, authenticating: data)
    guard let combined = box.combined else {
        throw Failure(message: "AES-GCM returned no sealed box")
    }
    return ephemeralPoint + combined
}

// unseal opens a sealed P-384 scalar with the sealer key, under an evaluated context.
func unseal(_ sealed: Data, with sealer: SecureEnclave.P256.KeyAgreement.PrivateKey, _ data: Data) throws -> Data {
    guard sealed.count > pointSize else {
        throw Failure(message: "the sealed P-384 key is too short")
    }
    let ephemeralPoint = Data(sealed.prefix(pointSize))
    let secret = try sealer.sharedSecretFromKeyAgreement(
        with: P256.KeyAgreement.PublicKey(x963Representation: ephemeralPoint))
    let key = sealKey(secret, ephemeral: ephemeralPoint, sealer: sealer.publicKey.x963Representation)
    let box = try AES.GCM.SealedBox(combined: Data(sealed.dropFirst(pointSize)))
    return try AES.GCM.open(box, using: key, authenticating: data)
}

// authenticate asks for Touch ID once. The evaluated context authorizes each use of a key
// after it, so one request asks once for all its keys.
func authenticate(_ reason: String) async throws -> LAContext {
    let auth = LAContext()
    auth.localizedReason = reason
    _ = try await auth.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
    return auth
}

func newSealer(_ control: SecAccessControl) throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
    guard SecureEnclave.isAvailable else {
        throw Failure(message: "this Mac has no Secure Enclave")
    }
    return try SecureEnclave.P256.KeyAgreement.PrivateKey(compactRepresentable: false, accessControl: control)
}

func create() throws -> [String: Data] {
    let control = try accessControl()
    let sealer = try newSealer(control)
    let mldsa = try SecureEnclave.MLDSA87.PrivateKey(accessControl: control)
    let p384 = P384.Signing.PrivateKey()
    let mldsaPublic = mldsa.publicKey.rawRepresentation
    let p384Public = p384.publicKey.x963Representation
    return [
        "mldsaKey": mldsa.dataRepresentation,
        "mldsaPublic": mldsaPublic,
        "sealerKey": sealer.dataRepresentation,
        "sealedP384": try seal(p384.rawRepresentation, for: sealer, sealData(sshKind, mldsaPublic, p384Public)),
        "p384Public": p384Public,
    ]
}

func createSeal() throws -> [String: Data] {
    let control = try accessControl()
    let sealer = try newSealer(control)
    let kem = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: control)
    let p384 = P384.KeyAgreement.PrivateKey()
    let kemPublic = kem.publicKey.rawRepresentation
    let p384Public = p384.publicKey.x963Representation
    return [
        "kemKey": kem.dataRepresentation,
        "kemPublic": kemPublic,
        "sealerKey": sealer.dataRepresentation,
        "sealedP384": try seal(p384.rawRepresentation, for: sealer, sealData(sealKind, kemPublic, p384Public)),
        "p384Public": p384Public,
    ]
}

// openSSHKey opens both keys of an ssh key under one Touch ID: the ML-DSA-87 key of the
// Secure Enclave and the sealed P-384 key, each checked against its public key. The caller
// clears scalar after its use.
func openSSHKey(_ request: Request, _ op: String) async throws
    -> (mldsa: SecureEnclave.MLDSA87.PrivateKey, p384: P384.Signing.PrivateKey, scalar: Data)
{
    guard let reason = request.reason, !reason.isEmpty,
        let mldsaKey = request.mldsaKey, let mldsaPublic = request.mldsaPublic,
        let sealerKey = request.sealerKey, let sealed = request.sealedP384,
        let p384Public = request.p384Public, request.message != nil, request.context != nil
    else {
        throw Failure(message: "malformed \(op) request")
    }
    let auth = try await authenticate(reason)
    let mldsa = try SecureEnclave.MLDSA87.PrivateKey(
        dataRepresentation: mldsaKey, authenticationContext: auth)
    guard mldsa.publicKey.rawRepresentation == mldsaPublic else {
        throw Failure(message: "the Secure Enclave key does not match the public key")
    }
    let sealer = try SecureEnclave.P256.KeyAgreement.PrivateKey(
        dataRepresentation: sealerKey, authenticationContext: auth)
    var scalar = try unseal(sealed, with: sealer, sealData(sshKind, mldsaPublic, p384Public))
    do {
        let p384 = try P384.Signing.PrivateKey(rawRepresentation: scalar)
        guard p384.publicKey.x963Representation == p384Public else {
            throw Failure(message: "the sealed P-384 key does not match the public key")
        }
        return (mldsa, p384, scalar)
    } catch {
        scalar.resetBytes(in: 0..<scalar.count)
        throw error
    }
}

func sign(_ request: Request) async throws -> [String: Data] {
    var key = try await openSSHKey(request, "sign")
    defer { key.scalar.resetBytes(in: 0..<key.scalar.count) }
    let message = request.message ?? Data()
    return [
        "mldsaSignature": try key.mldsa.signature(for: message, context: request.context ?? Data()),
        "p384Signature": try key.p384.signature(for: message).rawRepresentation,
    ]
}

func signUnseal(_ request: Request) async throws -> [String: Data] {
    var key = try await openSSHKey(request, "sign-unseal")
    defer { key.scalar.resetBytes(in: 0..<key.scalar.count) }
    return [
        "mldsaSignature": try key.mldsa.signature(
            for: request.message ?? Data(), context: request.context ?? Data()),
        "p384Key": Data(key.scalar),
    ]
}

func decapsulate(_ request: Request) async throws -> [String: Data] {
    guard let reason = request.reason, !reason.isEmpty,
        let kemKey = request.kemKey, let kemPublic = request.kemPublic,
        let sealerKey = request.sealerKey, let sealed = request.sealedP384,
        let p384Public = request.p384Public, let ciphertext = request.ciphertext,
        let peer = request.peer
    else {
        throw Failure(message: "malformed decapsulate request")
    }
    let auth = try await authenticate(reason)
    let kem = try SecureEnclave.MLKEM1024.PrivateKey(
        dataRepresentation: kemKey, authenticationContext: auth)
    guard kem.publicKey.rawRepresentation == kemPublic else {
        throw Failure(message: "the Secure Enclave key does not match the public key")
    }
    let sealer = try SecureEnclave.P256.KeyAgreement.PrivateKey(
        dataRepresentation: sealerKey, authenticationContext: auth)
    var scalar = try unseal(sealed, with: sealer, sealData(sealKind, kemPublic, p384Public))
    defer { scalar.resetBytes(in: 0..<scalar.count) }
    let p384 = try P384.KeyAgreement.PrivateKey(rawRepresentation: scalar)
    guard p384.publicKey.x963Representation == p384Public else {
        throw Failure(message: "the sealed P-384 key does not match the public key")
    }
    let kemShared = try kem.decapsulate(ciphertext)
    let p384Shared = try p384.sharedSecretFromKeyAgreement(
        with: P384.KeyAgreement.PublicKey(x963Representation: peer))
    return [
        "kemShared": kemShared.withUnsafeBytes { Data($0) },
        "p384Shared": p384Shared.withUnsafeBytes { Data($0) },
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
    case "sign-unseal":
        answer = try await signUnseal(request)
    case "create-seal":
        answer = try createSeal()
    case "decapsulate":
        answer = try await decapsulate(request)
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
