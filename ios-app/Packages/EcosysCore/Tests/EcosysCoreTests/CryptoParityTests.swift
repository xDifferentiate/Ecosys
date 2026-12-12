import Foundation
import XCTest
@testable import EcosysCore

private struct CryptoVectorsDocument: Decodable {
    let rfc7748_section6_1: Rfc7748Section61
    let rfc7748_section5_2_vec1: Rfc7748Section52Vec1
    let invalid_low_order_public_key_b64: String
    let hkdf_sha256: HkdfVector
    let aes_256_gcm_envelope_v1: AesGcmEnvelopeVector

    struct Rfc7748Section61: Decodable {
        let alicePrivateHex: String
        let alicePublicHex: String
        let alicePublicB64: String
        let bobPrivateHex: String
        let bobPublicHex: String
        let bobPublicB64: String
        let sharedSecretHex: String
    }

    struct Rfc7748Section52Vec1: Decodable {
        let scalarHex: String
        let uCoordHex: String
        let expectedOutputHex: String
    }

    struct HkdfVector: Decodable {
        let sharedSecretHex: String
        let saltUtf8: String
        let deviceIdA: String
        let deviceIdB: String
        let expectedInfoUtf8: String
        let expectedSessionKeyHex: String
        let expectedSessionKeyB64: String
    }

    struct AesGcmEnvelopeVector: Decodable {
        let sessionKeyHex: String
        let version: Int
        let msgId: String
        let senderDeviceId: String
        let timestampMs: Int64
        let type: String
        let expectedAadUtf8: String
        let nonceB64: String
        let plaintextUtf8: String
        let expectedCiphertextPlusTagHex: String
        let expectedCiphertextPlusTagB64: String
    }
}

final class CryptoParityTests: XCTestCase {
    func testX25519Rfc7748Section6_1MatchesVectors() throws {
        let vectors = try TestVectorLoader.loadJson(CryptoVectorsDocument.self, fileName: "crypto_vectors.json")
        let alicePriv = try XCTUnwrap(Data(hexString: vectors.rfc7748_section6_1.alicePrivateHex))
        let bobPriv = try XCTUnwrap(Data(hexString: vectors.rfc7748_section6_1.bobPrivateHex))

        let alicePub = try EcosysCrypto.deriveX25519PublicKey(privateKey: alicePriv)
        let bobPub = try EcosysCrypto.deriveX25519PublicKey(privateKey: bobPriv)

        XCTAssertEqual(alicePub.hexString, vectors.rfc7748_section6_1.alicePublicHex)
        XCTAssertEqual(alicePub.base64EncodedString(), vectors.rfc7748_section6_1.alicePublicB64)
        XCTAssertEqual(bobPub.hexString, vectors.rfc7748_section6_1.bobPublicHex)
        XCTAssertEqual(bobPub.base64EncodedString(), vectors.rfc7748_section6_1.bobPublicB64)

        let sharedAB = try EcosysCrypto.computeX25519SharedSecret(privateKey: alicePriv, peerPublicKey: bobPub)
        let sharedBA = try EcosysCrypto.computeX25519SharedSecret(privateKey: bobPriv, peerPublicKey: alicePub)

        XCTAssertEqual(sharedAB.hexString, vectors.rfc7748_section6_1.sharedSecretHex)
        XCTAssertEqual(sharedAB, sharedBA)
    }

    func testX25519Rfc7748Section5_2Vector1Matches() throws {
        let vectors = try TestVectorLoader.loadJson(CryptoVectorsDocument.self, fileName: "crypto_vectors.json")
        let scalar = try XCTUnwrap(Data(hexString: vectors.rfc7748_section5_2_vec1.scalarHex))
        let uCoord = try XCTUnwrap(Data(hexString: vectors.rfc7748_section5_2_vec1.uCoordHex))

        let actual = try EcosysCrypto.computeX25519SharedSecret(privateKey: scalar, peerPublicKey: uCoord)
        XCTAssertEqual(actual.hexString, vectors.rfc7748_section5_2_vec1.expectedOutputHex)
    }

    func testX25519RejectsAllZeroAndLowOrderPublicKeys() throws {
        let vectors = try TestVectorLoader.loadJson(CryptoVectorsDocument.self, fileName: "crypto_vectors.json")
        let local = EcosysCrypto.generateX25519KeyPair()
        let zeroPub = try XCTUnwrap(Data(base64Encoded: vectors.invalid_low_order_public_key_b64))

        XCTAssertThrowsError(try EcosysCrypto.computeX25519SharedSecret(privateKey: local.privateKey, peerPublicKey: zeroPub))

        var orderOne = Data(repeating: 0, count: 32)
        orderOne[0] = 1
        XCTAssertThrowsError(try EcosysCrypto.computeX25519SharedSecret(privateKey: local.privateKey, peerPublicKey: orderOne))
    }

    func testHkdfSha256MatchesVectorAndIsOrderAndCaseInvariant() throws {
        let vectors = try TestVectorLoader.loadJson(CryptoVectorsDocument.self, fileName: "crypto_vectors.json")
        let sharedSecret = try XCTUnwrap(Data(hexString: vectors.hkdf_sha256.sharedSecretHex))

        let infoData = try EcosysCrypto.buildCanonicalPairInfo(
            deviceIdA: vectors.hkdf_sha256.deviceIdA,
            deviceIdB: vectors.hkdf_sha256.deviceIdB
        )
        XCTAssertEqual(String(data: infoData, encoding: .utf8), vectors.hkdf_sha256.expectedInfoUtf8)

        let keyAB = try EcosysCrypto.deriveSessionKey(
            sharedSecret: sharedSecret,
            deviceIdA: vectors.hkdf_sha256.deviceIdA,
            deviceIdB: vectors.hkdf_sha256.deviceIdB
        )
        let keyBA = try EcosysCrypto.deriveSessionKey(
            sharedSecret: sharedSecret,
            deviceIdA: vectors.hkdf_sha256.deviceIdB,
            deviceIdB: vectors.hkdf_sha256.deviceIdA
        )

        XCTAssertEqual(keyAB.hexString, vectors.hkdf_sha256.expectedSessionKeyHex)
        XCTAssertEqual(keyAB.base64EncodedString(), vectors.hkdf_sha256.expectedSessionKeyB64)
        XCTAssertEqual(keyAB, keyBA)

        let lowerHexId = "550e8400-e29b-41d4-a716-446655440000"
        let upperHexId = " 550E8400-E29B-41D4-A716-446655440000 "
        let keyMixed1 = try EcosysCrypto.deriveSessionKey(sharedSecret: sharedSecret, deviceIdA: lowerHexId, deviceIdB: vectors.hkdf_sha256.deviceIdA)
        let keyMixed2 = try EcosysCrypto.deriveSessionKey(sharedSecret: sharedSecret, deviceIdA: vectors.hkdf_sha256.deviceIdA.uppercased(), deviceIdB: upperHexId)
        XCTAssertEqual(keyMixed1, keyMixed2)
    }

    func testAes256GcmEnvelopeVectorMatchesAndRejectsTampering() throws {
        let vectors = try TestVectorLoader.loadJson(CryptoVectorsDocument.self, fileName: "crypto_vectors.json")
        let vec = vectors.aes_256_gcm_envelope_v1

        let key = try XCTUnwrap(Data(hexString: vec.sessionKeyHex))
        let nonce = try XCTUnwrap(Data(base64Encoded: vec.nonceB64))
        let msgType = try XCTUnwrap(EcosysMessageType(rawValue: vec.type))
        let aad = try EcosysEnvelope.buildCanonicalAad(
            version: vec.version,
            msgId: vec.msgId,
            senderDeviceId: vec.senderDeviceId,
            timestampMs: vec.timestampMs,
            type: msgType
        )
        XCTAssertEqual(String(data: aad, encoding: .utf8), vec.expectedAadUtf8)

        let plaintext = Data(vec.plaintextUtf8.utf8)
        let encrypted = try EcosysCrypto.encryptAesGcm(key: key, nonce: nonce, plaintext: plaintext, aad: aad)

        XCTAssertEqual(encrypted.hexString, vec.expectedCiphertextPlusTagHex)
        XCTAssertEqual(encrypted.base64EncodedString(), vec.expectedCiphertextPlusTagB64)

        let decrypted = try EcosysCrypto.decryptAesGcm(key: key, nonce: nonce, ciphertextPlusTag: encrypted, aad: aad)
        XCTAssertEqual(String(data: decrypted, encoding: .utf8), vec.plaintextUtf8)

        var tamperedCipher = encrypted
        tamperedCipher[tamperedCipher.startIndex] ^= 0xFF
        XCTAssertThrowsError(try EcosysCrypto.decryptAesGcm(key: key, nonce: nonce, ciphertextPlusTag: tamperedCipher, aad: aad))

        var tamperedTag = encrypted
        tamperedTag[tamperedTag.endIndex - 1] ^= 0x01
        XCTAssertThrowsError(try EcosysCrypto.decryptAesGcm(key: key, nonce: nonce, ciphertextPlusTag: tamperedTag, aad: aad))

        var tamperedAad = aad
        tamperedAad[tamperedAad.endIndex - 1] ^= 0x01
        XCTAssertThrowsError(try EcosysCrypto.decryptAesGcm(key: key, nonce: nonce, ciphertextPlusTag: encrypted, aad: tamperedAad))
    }
}

private extension Data {
    init?(hexString: String) {
        let chars = Array(hexString)
        guard chars.count % 2 == 0 else { return nil }
        var bytes = Data(capacity: chars.count / 2)
        for idx in stride(from: 0, to: chars.count, by: 2) {
            let slice = String([chars[idx], chars[idx + 1]])
            guard let byte = UInt8(slice, radix: 16) else { return nil }
            bytes.append(byte)
        }
        self = bytes
    }

    var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }
}
