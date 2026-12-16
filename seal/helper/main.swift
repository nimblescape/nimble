// nimble-enclave is the Secure Enclave helper of nimble (Go package seal, enclavehelper.go).
// It makes and uses four kinds of keys:
//
//   - the ssh keys of type ssh-mldsa87-p384: the ML-DSA-87 key is in the Secure Enclave;
//   - the sealing keys of nimble token (ML-KEM-1024 + P-384): the ML-KEM-1024 key is in the
//     Secure Enclave;
//   - the daily ssh keys of type ssh-ed25519: the Ed25519 key is sealed in the Secure Enclave
//     in the same way as the P-384 keys;
//   - the ssh keys of type ssh-mldsa44-ed25519: nimble makes the key (the Secure Enclave has
//     neither ML-DSA-44 nor Ed25519), and the helper seals it in the same way as the P-384 keys.
//
// The P-384 key of both is sealed in the Secure Enclave with ML-KEM-1024 + ECC: it opens only
// with two sealer keys of the Secure Enclave, an ML-KEM-1024 key and a P-256 key (the only
// curve of the Secure Enclave). It is opened inside this process, for one use. Only the
// request sign-unseal gives it out: to the caller, for one signature of its own.
//
// Every use of a key asks for Touch ID, and only the fingers that were enrolled when the key
// was made open it (see accessControl).
//
// nimble compiles this file on the Mac with swiftc and signs the result ad hoc. It needs
// macOS 26 or later: the Secure Enclave keys for ML-DSA and ML-KEM came with it.
//
// The helper reads one request as JSON on stdin and writes one answer as JSON on stdout.
// Every byte field is base64. Exit status 0: the answer holds the result. Exit status 1: the
// answer holds "error".
//
//   {"op":"create"}
//     -> {"mldsaKey", "mldsaPublic", "sealerKey", "sealerKemKey", "sealedP384", "p384Public"}
//        No Touch ID. The keys are new. mldsaKey, sealerKey (P-256) and sealerKemKey
//        (ML-KEM-1024) are the Secure Enclave's encrypted handles of its keys: they work only
//        on this Mac.
//   {"op":"sign", "reason", the six fields of create, "message", "context"}
//     -> {"mldsaSignature", "p384Signature"}
//        Touch ID asks once, with reason as its text. ML-DSA-87 signs message with context.
//        P-384 signs message (ECDSA over SHA-384); p384Signature is r || s, 48 bytes each.
//   {"op":"sign-unseal", "reason", the six fields of create, "message", "context"}
//     -> {"mldsaSignature", "p384Key"}
//        Touch ID asks once, with reason as its text. ML-DSA-87 signs message with context,
//        as in sign. p384Key is the opened P-384 key (its 48-byte scalar), checked against
//        p384Public: the caller signs with it itself and clears it. The helper makes no
//        P-384 signature and clears its own copy.
//   {"op":"create-seal"}
//     -> {"kemKey", "kemPublic", "sealerKey", "sealerKemKey", "sealedP384", "p384Public"}
//        No Touch ID. The keys are new. kemKey, sealerKey and sealerKemKey work only on this
//        Mac.
//   {"op":"decapsulate", "reason", the six fields of create-seal, "ciphertext", "peer"}
//     -> {"kemShared", "p384Shared"}
//        Touch ID asks once, with reason as its text. kemShared is the ML-KEM-1024 shared
//        secret of ciphertext (32 bytes). p384Shared is the P-384 key agreement with the
//        uncompressed point peer: its x coordinate (48 bytes).
//   {"op":"create-ed25519"}
//     -> {"sealerKey", "sealerKemKey", "sealedEd25519", "ed25519Public"}
//        No Touch ID. The keys are new. sealedEd25519 is the 32-byte seed of the Ed25519 key,
//        sealed as a P-384 key is, with the kind "nimble-enclave ssh-ed25519 v1".
//   {"op":"unseal-ed25519", "reason", the four fields of create-ed25519}
//     -> {"ed25519Key"}
//        Touch ID asks once, with reason as its text. ed25519Key is the opened 32-byte seed,
//        checked against ed25519Public: the caller signs with it and clears it.
//   {"op":"seal-mldsa44-ed25519", "mldsa44Ed25519Key", "mldsa44Ed25519Public"}
//     -> {"sealerKey", "sealerKemKey", "sealedMldsa44Ed25519"}
//        No Touch ID. The sealer keys are new. mldsa44Ed25519Key is the 64-byte private key of
//        an ssh-mldsa44-ed25519 key that nimble made: the ML-DSA-44 seed, then the Ed25519
//        seed. mldsa44Ed25519Public is its 1344-byte public key: the ML-DSA-44 public key,
//        then the Ed25519 public key. The helper checks the Ed25519 half (CryptoKit has no
//        ML-DSA-44: nimble checks that half) and seals the key as a P-384 key is, with the
//        kind "nimble-enclave ssh-mldsa44-ed25519 v1".
//   {"op":"unseal-mldsa44-ed25519", "reason", "sealerKey", "sealerKemKey", "sealedMldsa44Ed25519",
//    "mldsa44Ed25519Public"}
//     -> {"mldsa44Ed25519Key"}
//        Touch ID asks once, with reason as its text. mldsa44Ed25519Key is the opened 64-byte
//        key, its Ed25519 half checked against mldsa44Ed25519Public: the caller checks the
//        ML-DSA-44 half, signs with the key and clears it.
//
// The seal of the P-384 key is hybrid, ML-KEM-1024 + ECC. An encapsulation to the ML-KEM-1024
// sealer key gives one shared secret. An ephemeral P-256 key agrees a second one with the
// P-256 sealer key. HKDF-SHA512 derives an AES-256-GCM key from both secrets (ML-KEM first),
// with salt = ML-KEM-1024 ciphertext || ephemeral point || P-256 sealer point and
// info = "nimble-enclave p384 seal v1". The additional data is the kind of the key,
// "nimble-enclave ssh-mldsa87-p384 v1" or "nimble-enclave seal mlkem1024-p384 v1", followed by
// the public key of the Secure Enclave (mldsaPublic or kemPublic) and p384Public. sealedP384
// is ML-KEM-1024 ciphertext (1568 bytes) || ephemeral point (65 bytes) || nonce (12 bytes) ||
// ciphertext of the 48-byte scalar || tag (16 bytes): 1709 bytes.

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
    var sealerKemKey: Data?
    var sealedP384: Data?
    var p384Public: Data?
    var message: Data?
    var context: Data?
    var kemKey: Data?
    var kemPublic: Data?
    var ciphertext: Data?
    var peer: Data?
    var sealedEd25519: Data?
    var ed25519Public: Data?
    var mldsa44Ed25519Key: Data?
    var mldsa44Ed25519Public: Data?
    var sealedMldsa44Ed25519: Data?
}

let sshKind = "nimble-enclave ssh-mldsa87-p384 v1"
let sealKind = "nimble-enclave seal mlkem1024-p384 v1"
let ed25519Kind = "nimble-enclave ssh-ed25519 v1"
let mldsa44Ed25519Kind = "nimble-enclave ssh-mldsa44-ed25519 v1"

let kemCiphertextSize = 1568 // an ML-KEM-1024 ciphertext
let pointSize = 65 // an uncompressed P-256 point
let mldsa44Ed25519KeySize = 64 // the ML-DSA-44 seed and the Ed25519 seed
let mldsa44Ed25519PublicSize = 1344 // the ML-DSA-44 public key and the Ed25519 public key

// Sealer is the pair of Secure Enclave keys that seals a P-384 key: both open it together.
struct Sealer {
    let kem: SecureEnclave.MLKEM1024.PrivateKey
    let ec: SecureEnclave.P256.KeyAgreement.PrivateKey
}

// Every use of a key asks for Touch ID. A key does not leave this Mac. Only the fingers that
// are enrolled in Touch ID when the key is made open it (.biometryCurrentSet): when a finger
// is added or removed, the Secure Enclave refuses the key for good, and nimble makes a new
// one (nimble key enclave renew, nimble token key enclave renew). There is no fallback to
// the login password.
func accessControl() throws -> SecAccessControl {
    var error: Unmanaged<CFError>?
    guard let control = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], &error)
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

func sealKey(_ pq: SymmetricKey, _ t: SharedSecret, salt: Data) -> SymmetricKey {
    var secret = pq.withUnsafeBytes { Data($0) }
    secret.append(t.withUnsafeBytes { Data($0) })
    defer { secret.resetBytes(in: 0..<secret.count) }
    return HKDF<SHA512>.deriveKey(
        inputKeyMaterial: SymmetricKey(data: secret), salt: salt,
        info: Data("nimble-enclave p384 seal v1".utf8), outputByteCount: 32)
}

// seal encrypts the P-384 scalar for the sealer. No Touch ID: only its public keys.
func seal(_ scalar: Data, for sealer: Sealer, _ data: Data) throws -> Data {
    let encapsulation = try sealer.kem.publicKey.encapsulate()
    let ciphertext = encapsulation.encapsulated
    guard ciphertext.count == kemCiphertextSize else {
        throw Failure(message: "the ML-KEM-1024 ciphertext has \(ciphertext.count) bytes")
    }
    let ephemeral = P256.KeyAgreement.PrivateKey()
    let ephemeralPoint = ephemeral.publicKey.x963Representation
    let t = try ephemeral.sharedSecretFromKeyAgreement(with: sealer.ec.publicKey)
    let key = sealKey(
        encapsulation.sharedSecret, t,
        salt: ciphertext + ephemeralPoint + sealer.ec.publicKey.x963Representation)
    let box = try AES.GCM.seal(scalar, using: key, authenticating: data)
    guard let combined = box.combined else {
        throw Failure(message: "AES-GCM returned no sealed box")
    }
    return ciphertext + ephemeralPoint + combined
}

// unseal opens a sealed P-384 scalar with the sealer, under an evaluated context.
func unseal(_ sealed: Data, with sealer: Sealer, _ data: Data) throws -> Data {
    guard sealed.count > kemCiphertextSize + pointSize else {
        throw Failure(message: "the sealed P-384 key is too short")
    }
    let ciphertext = Data(sealed.prefix(kemCiphertextSize))
    let ephemeralPoint = Data(sealed.dropFirst(kemCiphertextSize).prefix(pointSize))
    let pq = try sealer.kem.decapsulate(ciphertext)
    let t = try sealer.ec.sharedSecretFromKeyAgreement(
        with: P256.KeyAgreement.PublicKey(x963Representation: ephemeralPoint))
    let key = sealKey(pq, t, salt: ciphertext + ephemeralPoint + sealer.ec.publicKey.x963Representation)
    let box = try AES.GCM.SealedBox(combined: Data(sealed.dropFirst(kemCiphertextSize + pointSize)))
    return try AES.GCM.open(box, using: key, authenticating: data)
}

// authenticate asks for Touch ID once. The evaluated context authorizes each use of a key
// after it, so one request asks once for all its keys. A finger placed on the sensor before
// the request, for example to unlock the Mac, counts for nothing: the reuse time is 0, and
// each run of the helper is a new process with a new context.
func authenticate(_ reason: String) async throws -> LAContext {
    let auth = LAContext()
    auth.touchIDAuthenticationAllowableReuseDuration = 0
    auth.localizedReason = reason
    _ = try await auth.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
    return auth
}

func newSealer(_ control: SecAccessControl) throws -> Sealer {
    guard SecureEnclave.isAvailable else {
        throw Failure(message: "this Mac has no Secure Enclave")
    }
    return Sealer(
        kem: try SecureEnclave.MLKEM1024.PrivateKey(accessControl: control),
        ec: try SecureEnclave.P256.KeyAgreement.PrivateKey(compactRepresentable: false, accessControl: control))
}

// openSealer opens the sealer from its handles, under an evaluated context.
func openSealer(kem: Data, ec: Data, _ auth: LAContext) throws -> Sealer {
    Sealer(
        kem: try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: kem, authenticationContext: auth),
        ec: try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: ec, authenticationContext: auth))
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
        "sealerKey": sealer.ec.dataRepresentation,
        "sealerKemKey": sealer.kem.dataRepresentation,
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
        "sealerKey": sealer.ec.dataRepresentation,
        "sealerKemKey": sealer.kem.dataRepresentation,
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
        let sealerKey = request.sealerKey, let sealerKemKey = request.sealerKemKey,
        let sealed = request.sealedP384, let p384Public = request.p384Public,
        request.message != nil, request.context != nil
    else {
        throw Failure(message: "malformed \(op) request")
    }
    let auth = try await authenticate(reason)
    let mldsa = try SecureEnclave.MLDSA87.PrivateKey(
        dataRepresentation: mldsaKey, authenticationContext: auth)
    guard mldsa.publicKey.rawRepresentation == mldsaPublic else {
        throw Failure(message: "the Secure Enclave key does not match the public key")
    }
    let sealer = try openSealer(kem: sealerKemKey, ec: sealerKey, auth)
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
        let sealerKey = request.sealerKey, let sealerKemKey = request.sealerKemKey,
        let sealed = request.sealedP384, let p384Public = request.p384Public,
        let ciphertext = request.ciphertext, let peer = request.peer
    else {
        throw Failure(message: "malformed decapsulate request")
    }
    let auth = try await authenticate(reason)
    let kem = try SecureEnclave.MLKEM1024.PrivateKey(
        dataRepresentation: kemKey, authenticationContext: auth)
    guard kem.publicKey.rawRepresentation == kemPublic else {
        throw Failure(message: "the Secure Enclave key does not match the public key")
    }
    let sealer = try openSealer(kem: sealerKemKey, ec: sealerKey, auth)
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

func createEd25519() throws -> [String: Data] {
    let control = try accessControl()
    let sealer = try newSealer(control)
    let key = Curve25519.Signing.PrivateKey()
    let publicKey = key.publicKey.rawRepresentation
    return [
        "sealerKey": sealer.ec.dataRepresentation,
        "sealerKemKey": sealer.kem.dataRepresentation,
        "sealedEd25519": try seal(key.rawRepresentation, for: sealer, sealData(ed25519Kind, publicKey, Data())),
        "ed25519Public": publicKey,
    ]
}

func unsealEd25519(_ request: Request) async throws -> [String: Data] {
    guard let reason = request.reason, !reason.isEmpty,
        let sealerKey = request.sealerKey, let sealerKemKey = request.sealerKemKey,
        let sealed = request.sealedEd25519, let publicKey = request.ed25519Public
    else {
        throw Failure(message: "malformed unseal-ed25519 request")
    }
    let auth = try await authenticate(reason)
    let sealer = try openSealer(kem: sealerKemKey, ec: sealerKey, auth)
    var seed = try unseal(sealed, with: sealer, sealData(ed25519Kind, publicKey, Data()))
    defer { seed.resetBytes(in: 0..<seed.count) }
    let key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
    guard key.publicKey.rawRepresentation == publicKey else {
        throw Failure(message: "the sealed Ed25519 key does not match the public key")
    }
    return ["ed25519Key": Data(seed)]
}

// checkMLDSA44Ed25519 checks the sizes of an ssh-mldsa44-ed25519 key and its public key, and
// its Ed25519 half against the public key. CryptoKit has no ML-DSA-44: nimble checks that half.
func checkMLDSA44Ed25519(_ key: Data, _ publicKey: Data) throws {
    guard key.count == mldsa44Ed25519KeySize, publicKey.count == mldsa44Ed25519PublicSize else {
        throw Failure(message: "the ssh-mldsa44-ed25519 key has the wrong size")
    }
    let ed25519 = try Curve25519.Signing.PrivateKey(rawRepresentation: key.suffix(32))
    guard ed25519.publicKey.rawRepresentation == publicKey.suffix(32) else {
        throw Failure(message: "the Ed25519 half of the key does not match the public key")
    }
}

func sealMLDSA44Ed25519(_ request: Request) throws -> [String: Data] {
    guard var key = request.mldsa44Ed25519Key, let publicKey = request.mldsa44Ed25519Public else {
        throw Failure(message: "malformed seal-mldsa44-ed25519 request")
    }
    defer { key.resetBytes(in: 0..<key.count) }
    try checkMLDSA44Ed25519(key, publicKey)
    let sealer = try newSealer(try accessControl())
    return [
        "sealerKey": sealer.ec.dataRepresentation,
        "sealerKemKey": sealer.kem.dataRepresentation,
        "sealedMldsa44Ed25519": try seal(key, for: sealer, sealData(mldsa44Ed25519Kind, publicKey, Data())),
    ]
}

func unsealMLDSA44Ed25519(_ request: Request) async throws -> [String: Data] {
    guard let reason = request.reason, !reason.isEmpty,
        let sealerKey = request.sealerKey, let sealerKemKey = request.sealerKemKey,
        let sealed = request.sealedMldsa44Ed25519, let publicKey = request.mldsa44Ed25519Public
    else {
        throw Failure(message: "malformed unseal-mldsa44-ed25519 request")
    }
    let auth = try await authenticate(reason)
    let sealer = try openSealer(kem: sealerKemKey, ec: sealerKey, auth)
    var key = try unseal(sealed, with: sealer, sealData(mldsa44Ed25519Kind, publicKey, Data()))
    defer { key.resetBytes(in: 0..<key.count) }
    try checkMLDSA44Ed25519(key, publicKey)
    return ["mldsa44Ed25519Key": Data(key)]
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
    case "create-ed25519":
        answer = try createEd25519()
    case "unseal-ed25519":
        answer = try await unsealEd25519(request)
    case "seal-mldsa44-ed25519":
        answer = try sealMLDSA44Ed25519(request)
    case "unseal-mldsa44-ed25519":
        answer = try await unsealMLDSA44Ed25519(request)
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
