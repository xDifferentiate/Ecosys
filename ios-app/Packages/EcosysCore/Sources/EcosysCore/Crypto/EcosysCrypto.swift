import CryptoKit
import Foundation

public enum EcosysCryptoError: Error, Sendable, Equatable {
    case invalidKeyLength(expected: Int, actual: Int)
    case invalidNonceLength(expected: Int, actual: Int)
    case invalidCiphertextLength(minimum: Int, actual: Int)
    case lowOrderOrZeroKey
    case invalidDeviceId
    case invalidBase64
}

public struct X25519KeyPair: Sendable, Equatable {
    public let privateKey: Data
    public let publicKey: Data

    public init(privateKey: Data, publicKey: Data) {
        self.privateKey = privateKey
        self.publicKey = publicKey
    }

    public var publicKeyBase64: String {
        publicKey.base64EncodedString()
    }
}

public enum EcosysCrypto {
    public static let keyLength = 32
    public static let nonceLength = 12
    public static let tagLength = 16
    public static let hkdfSalt = "ecosys-v1"

    private static let hkdfSaltData = Data(hkdfSalt.utf8)

    public static func generateX25519KeyPair() -> X25519KeyPair {
        let priv = Curve25519.KeyAgreement.PrivateKey()
        return X25519KeyPair(
            privateKey: priv.rawRepresentation,
            publicKey: priv.publicKey.rawRepresentation
        )
    }

    public static func deriveX25519PublicKey(privateKey: Data) throws -> Data {
        guard privateKey.count == keyLength else {
            throw EcosysCryptoError.invalidKeyLength(expected: keyLength, actual: privateKey.count)
        }

        let priv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
        return priv.publicKey.rawRepresentation
    }

    public static func computeX25519SharedSecret(privateKey: Data, peerPublicKey: Data) throws -> Data {
        guard privateKey.count == keyLength else {
            throw EcosysCryptoError.invalidKeyLength(expected: keyLength, actual: privateKey.count)
        }
        guard peerPublicKey.count == keyLength else {
            throw EcosysCryptoError.invalidKeyLength(expected: keyLength, actual: peerPublicKey.count)
        }
        guard !isAllZero(peerPublicKey) else {
            throw EcosysCryptoError.lowOrderOrZeroKey
        }

        let priv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
        let pub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPublicKey)
        let shared = try priv.sharedSecretFromKeyAgreement(with: pub)
        let secretData = shared.withUnsafeBytes { Data($0) }

        guard secretData.count == keyLength, !isAllZero(secretData) else {
            throw EcosysCryptoError.lowOrderOrZeroKey
        }

        return secretData
    }

    public static func buildCanonicalPairInfo(deviceIdA: String, deviceIdB: String) throws -> Data {
        let normA = try normalizeDeviceId(deviceIdA)
        let normB = try normalizeDeviceId(deviceIdB)

        let (first, second) = normA.utf8.lexicographicallyPrecedes(normB.utf8) ? (normA, normB) : (normB, normA)
        return Data("\(first)|\(second)".utf8)
    }

    public static func deriveSessionKey(sharedSecret: Data, deviceIdA: String, deviceIdB: String) throws -> Data {
        guard sharedSecret.count == keyLength else {
            throw EcosysCryptoError.invalidKeyLength(expected: keyLength, actual: sharedSecret.count)
        }
        guard !isAllZero(sharedSecret) else {
            throw EcosysCryptoError.lowOrderOrZeroKey
        }

        let info = try buildCanonicalPairInfo(deviceIdA: deviceIdA, deviceIdB: deviceIdB)
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: sharedSecret),
            salt: hkdfSaltData,
            info: info,
            outputByteCount: keyLength
        )
        return key.withUnsafeBytes { Data($0) }
    }

    public static func encryptAesGcm(key: Data, nonce: Data, plaintext: Data, aad: Data) throws -> Data {
        guard key.count == keyLength else {
            throw EcosysCryptoError.invalidKeyLength(expected: keyLength, actual: key.count)
        }
        guard nonce.count == nonceLength else {
            throw EcosysCryptoError.invalidNonceLength(expected: nonceLength, actual: nonce.count)
        }

        let gcmNonce = try AES.GCM.Nonce(data: nonce)
        let symmetricKey = SymmetricKey(data: key)
        let box = try AES.GCM.seal(plaintext, using: symmetricKey, nonce: gcmNonce, authenticating: aad)
        // Wire contract: Base64(cipherBytes || tag16) — NEVER SealedBox.combined
        // Fresh buffer so callers get zero-based indices (box.ciphertext is a slice)
        var output = Data(capacity: box.ciphertext.count + box.tag.count)
        output.append(box.ciphertext)
        output.append(box.tag)
        return output
    }

    public static func decryptAesGcm(key: Data, nonce: Data, ciphertextPlusTag: Data, aad: Data) throws -> Data {
        guard key.count == keyLength else {
            throw EcosysCryptoError.invalidKeyLength(expected: keyLength, actual: key.count)
        }
        guard nonce.count == nonceLength else {
            throw EcosysCryptoError.invalidNonceLength(expected: nonceLength, actual: nonce.count)
        }
        guard ciphertextPlusTag.count >= tagLength else {
            throw EcosysCryptoError.invalidCiphertextLength(minimum: tagLength, actual: ciphertextPlusTag.count)
        }

        let rawCiphertext = ciphertextPlusTag.dropLast(tagLength)
        let tag = ciphertextPlusTag.suffix(tagLength)
        let gcmNonce = try AES.GCM.Nonce(data: nonce)
        let sealedBox = try AES.GCM.SealedBox(nonce: gcmNonce, ciphertext: rawCiphertext, tag: tag)
        let symmetricKey = SymmetricKey(data: key)
        return try AES.GCM.open(sealedBox, using: symmetricKey, authenticating: aad)
    }

    public static func sha256Hex(_ data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    public static func sha256FileHex(at url: URL, bufferSize: Int = 65_536) throws -> String {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }

        var hasher = SHA256()
        while true {
            let chunk = try handle.read(upToCount: bufferSize) ?? Data()
            if chunk.isEmpty {
                break
            }
            hasher.update(data: chunk)
        }
        let digest = hasher.finalize()
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    public static func hmacSha256Hex(key: Data, data: Data) throws -> String {
        guard key.count == keyLength else {
            throw EcosysCryptoError.invalidKeyLength(expected: keyLength, actual: key.count)
        }
        let code = HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key))
        return code.map { String(format: "%02x", $0) }.joined()
    }

    public static func constantTimeEquals(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else {
            return false
        }
        var diff: UInt8 = 0
        for (a, b) in zip(lhs, rhs) {
            diff |= (a ^ b)
        }
        return diff == 0
    }

    public static func isAllZero(_ data: Data) -> Bool {
        var acc: UInt8 = 0
        for byte in data {
            acc |= byte
        }
        return acc == 0
    }

    private static func normalizeDeviceId(_ raw: String) throws -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty,
              !trimmed.contains("|"),
              !trimmed.contains("\r"),
              !trimmed.contains("\n") else {
            throw EcosysCryptoError.invalidDeviceId
        }
        return trimmed
    }
}
