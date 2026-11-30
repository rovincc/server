#include "PasswordHash.h"

#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <vector>
#include <string>
#include <algorithm>
#include <limits>

namespace {
    constexpr ULONG SALT_SIZE = 16;
    constexpr ULONG HASH_SIZE = 32;
    constexpr ULONGLONG ITERATIONS = 600000;
    constexpr char FORMAT_PREFIX[] = "pbkdf2_sha256$";

    std::string toHex(const std::vector<unsigned char>& bytes) {
        constexpr char digits[] = "0123456789abcdef";
        std::string result;
        result.reserve(bytes.size() * 2);

        for (unsigned char byte : bytes) {
            result.push_back(digits[byte >> 4]);
            result.push_back(digits[byte & 0x0F]);
        }
        return result;
    }

    int hexValue(char value) {
        if (value >= '0' && value <= '9') return value - '0';
        if (value >= 'a' && value <= 'f') return value - 'a' + 10;
        if (value >= 'A' && value <= 'F') return value - 'A' + 10;
        return -1;
    }

    bool fromHex(const std::string& text, std::vector<unsigned char>& result) {
        if (text.empty() || text.size() % 2 != 0) {
            return false;
        }

        result.clear();
        result.reserve(text.size() / 2);

        for (std::size_t i = 0; i < text.size(); i += 2) {
            const int high = hexValue(text[i]);
            const int low = hexValue(text[i + 1]);
            if (high < 0 || low < 0) {
                return false;
            }
            result.push_back(static_cast<unsigned char>((high << 4) | low));
        }
        return true;
    }

    bool deriveHash(
        const std::string& password,
        const std::vector<unsigned char>& salt,
        ULONGLONG iterations,
        std::vector<unsigned char>& result
    ) {
        BCRYPT_ALG_HANDLE algorithm = nullptr;
        NTSTATUS status = BCryptOpenAlgorithmProvider(
            &algorithm,
            BCRYPT_SHA256_ALGORITHM,
            nullptr,
            BCRYPT_ALG_HANDLE_HMAC_FLAG
        );
        if (status < 0) {
            return false;
        }

        result.resize(HASH_SIZE);
        status = BCryptDeriveKeyPBKDF2(
            algorithm,
            reinterpret_cast<PUCHAR>(const_cast<char*>(password.data())),
            static_cast<ULONG>(password.size()),
            const_cast<PUCHAR>(salt.data()),
            static_cast<ULONG>(salt.size()),
            iterations,
            result.data(),
            static_cast<ULONG>(result.size()),
            0
        );

        BCryptCloseAlgorithmProvider(algorithm, 0);
        return status >= 0;
    }

    bool constantTimeEquals(
        const std::vector<unsigned char>& left,
        const std::vector<unsigned char>& right
    ) {
        if (left.size() != right.size()) {
            return false;
        }

        unsigned char difference = 0;
        for (std::size_t i = 0; i < left.size(); ++i) {
            difference |= left[i] ^ right[i];
        }
        return difference == 0;
    }
}

bool isPasswordHash(const std::string& value) {
    return value.rfind(FORMAT_PREFIX, 0) == 0;
}

bool hashPassword(const std::string& password, std::string& result) {
    if (password.size() > (std::numeric_limits<ULONG>::max)()) {
        return false;
    }

    std::vector<unsigned char> salt(SALT_SIZE);
    NTSTATUS status = BCryptGenRandom(
        nullptr,
        salt.data(),
        static_cast<ULONG>(salt.size()),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    );
    if (status < 0) {
        return false;
    }

    std::vector<unsigned char> hash;
    if (!deriveHash(password, salt, ITERATIONS, hash)) {
        return false;
    }

    result = std::string(FORMAT_PREFIX)
        + std::to_string(ITERATIONS) + "$"
        + toHex(salt) + "$"
        + toHex(hash);
    return true;
}

bool verifyPassword(const std::string& password, const std::string& storedHash) {
    if (password.size() > (std::numeric_limits<ULONG>::max)() || !isPasswordHash(storedHash)) {
        return false;
    }

    const std::size_t iterationsStart = sizeof(FORMAT_PREFIX) - 1;
    const std::size_t iterationsEnd = storedHash.find('$', iterationsStart);
    if (iterationsEnd == std::string::npos) {
        return false;
    }

    const std::size_t saltEnd = storedHash.find('$', iterationsEnd + 1);
    if (saltEnd == std::string::npos || storedHash.find('$', saltEnd + 1) != std::string::npos) {
        return false;
    }

    ULONGLONG iterations = 0;
    try {
        iterations = std::stoull(storedHash.substr(iterationsStart, iterationsEnd - iterationsStart));
    }
    catch (...) {
        return false;
    }

    // Ограничение защищает от чрезмерно больших значений в повреждённой БД.
    if (iterations < 100000 || iterations > 2000000) {
        return false;
    }

    std::vector<unsigned char> salt;
    std::vector<unsigned char> expectedHash;
    if (!fromHex(storedHash.substr(iterationsEnd + 1, saltEnd - iterationsEnd - 1), salt)
        || !fromHex(storedHash.substr(saltEnd + 1), expectedHash)) {
        return false;
    }

    if (salt.size() != SALT_SIZE || expectedHash.size() != HASH_SIZE) {
        return false;
    }

    std::vector<unsigned char> actualHash;
    if (!deriveHash(password, salt, iterations, actualHash)) {
        return false;
    }

    return constantTimeEquals(actualHash, expectedHash);
}
