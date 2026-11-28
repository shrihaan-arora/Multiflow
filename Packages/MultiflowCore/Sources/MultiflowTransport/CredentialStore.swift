import Foundation
import Security
import CryptoKit

/// Errors thrown while loading, saving, or validating relay credentials.
public enum CredentialStoreError: Error, LocalizedError, Equatable {
    case emptyCredential
    case invalidHexFormat
    case invalidKeyLength(expected: Int, actual: Int)
    case insecureFilePermissions(String)
    case fileReadFailed(String)
    case keychainStatus(OSStatus)
    case itemNotFound

    public var errorDescription: String? {
        switch self {
        case .emptyCredential:
            return "Credential material cannot be empty"
        case .invalidHexFormat:
            return "Credential input must contain valid even-length hex bytes"
        case .invalidKeyLength(let expected, let actual):
            return "Rejected PSK with invalid byte length \(actual); expected \(expected) bytes (truncated/interrupted input)"
        case .insecureFilePermissions(let path):
            return "Refused to read secret file '\(path)' with group/world permissions; run chmod 600"
        case .fileReadFailed(let msg):
            return "Failed to read secret file: \(msg)"
        case .keychainStatus(let status):
            return "macOS Keychain operation failed (OSStatus \(status))"
        case .itemNotFound:
            return "Requested credential was not found in macOS Keychain"
        }
    }
}

/// Manages sensitive client-side relay credentials (PSKs and optional client signing seeds)
/// in macOS Keychain or owner-only (`0600`) files — never accepting raw secrets via CLI flags.
public enum RelayCredentialStore {
    public static let defaultService = "com.multiflow.relay.psk"

    /// Stores a relay PSK in macOS Keychain scoped to the current user account.
    public static func savePSK(_ psk: Data, account: String, service: String = defaultService) throws {
        guard !psk.isEmpty else { throw CredentialStoreError.emptyCredential }

        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account
        ]
        let attributes: [CFString: Any] = [
            kSecValueData: psk,
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecAttrLabel: "Multiflow Relay PSK (\(account))"
        ]

        let existingStatus = SecItemCopyMatching(query as CFDictionary, nil)
        if existingStatus == errSecSuccess {
            let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
            guard updateStatus == errSecSuccess else {
                throw CredentialStoreError.keychainStatus(updateStatus)
            }
        } else if existingStatus == errSecItemNotFound {
            var addQuery = query
            for (k, v) in attributes { addQuery[k] = v }
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw CredentialStoreError.keychainStatus(addStatus)
            }
        } else {
            throw CredentialStoreError.keychainStatus(existingStatus)
        }
    }

    /// Retrieves a relay PSK from macOS Keychain.
    public static func loadPSK(account: String, service: String = defaultService) throws -> Data {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            throw CredentialStoreError.itemNotFound
        }
        guard status == errSecSuccess, let data = result as? Data else {
            throw CredentialStoreError.keychainStatus(status)
        }
        return data
    }

    /// Removes a relay PSK from macOS Keychain.
    public static func deletePSK(account: String, service: String = defaultService) throws {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw CredentialStoreError.keychainStatus(status)
        }
    }

    /// Loads a hex-encoded secret safely from an owner-only file (`0600` / `0400`).
    /// Refuses files readable by group or world (`posixPermissions & 0o077 != 0`).
    public static func loadHexSecretFromProtectedFile(
        atPath path: String,
        expectedByteCount: Int? = 32
    ) throws -> Data {
        let url = URL(fileURLWithPath: path)
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        if let perms = attrs[.posixPermissions] as? NSNumber {
            let mode = perms.intValue
            if (mode & 0o077) != 0 {
                throw CredentialStoreError.insecureFilePermissions(path)
            }
        }
        let rawString: String
        do {
            rawString = try String(contentsOf: url, encoding: .utf8)
        } catch {
            throw CredentialStoreError.fileReadFailed(error.localizedDescription)
        }
        return try parseHexPSK(from: rawString, expectedByteCount: expectedByteCount)
    }

    /// Parses trimmed hex-encoded PSK bytes supplied via stdin or protected file without touching disk.
    /// Rejects empty, non-hex, malformed, or truncated/interrupted inputs before modifying Keychain.
    public static func parseHexPSK(from rawString: String, expectedByteCount: Int? = 32) throws -> Data {
        let trimmed = rawString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw CredentialStoreError.emptyCredential
        }
        guard let decoded = RealMultipathValidator.decodeHex(trimmed), !decoded.isEmpty else {
            throw CredentialStoreError.invalidHexFormat
        }
        if let expectedByteCount, decoded.count != expectedByteCount {
            throw CredentialStoreError.invalidKeyLength(expected: expectedByteCount, actual: decoded.count)
        }
        return decoded
    }

    /// Computes a non-secret 16-hex-char SHA-256 fingerprint for display/logging verification without revealing secrets.
    public static func publicFingerprintHex(for publicKeyData: Data) -> String {
        let digest = SHA256.hash(data: publicKeyData)
        return digest.prefix(8).map { String(format: "%02x", $0) }.joined()
    }
}
