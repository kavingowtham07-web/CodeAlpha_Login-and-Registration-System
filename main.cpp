#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr const char* kDefaultDbPath = "users.db";
constexpr std::uint32_t kPbkdf2Iterations = 10000;
constexpr std::size_t kSaltBytes = 16;
constexpr std::size_t kKeyBytes = 32;
constexpr std::size_t kMinUsernameLen = 3;
constexpr std::size_t kMaxUsernameLen = 24;
constexpr std::size_t kMinPasswordLen = 8;
constexpr std::size_t kMaxPasswordLen = 64;

// ---------------------------------------------------------------------------
// String & Utility Helpers
// ---------------------------------------------------------------------------

std::string trim(const std::string& text) {
    const auto first = text.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        return "";
    }
    const auto last = text.find_last_not_of(" \t\r\n");
    return text.substr(first, last - first + 1);
}

std::string toLower(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return text;
}

std::vector<std::string> split(const std::string& text, char delimiter) {
    std::vector<std::string> parts;
    std::stringstream ss(text);
    std::string item;
    while (std::getline(ss, item, delimiter)) {
        parts.push_back(item);
    }
    if (!text.empty() && text.back() == delimiter) {
        parts.emplace_back("");
    }
    return parts;
}

std::string currentUtcTimestamp() {
    const std::time_t now = std::time(nullptr);
    std::tm utcTm;
    std::memset(&utcTm, 0, sizeof(utcTm));
#if defined(_MSC_VER)
    gmtime_s(&utcTm, &now);
#else
    if (const std::tm* tmp = std::gmtime(&now)) {
        utcTm = *tmp;
    }
#endif
    char buffer[32] = {};
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &utcTm);
    return std::string(buffer);
}

std::string bytesToHex(const std::uint8_t* data, std::size_t len) {
    static constexpr char kHexDigits[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        hex.push_back(kHexDigits[(data[i] >> 4) & 0x0F]);
        hex.push_back(kHexDigits[data[i] & 0x0F]);
    }
    return hex;
}

bool hexToBytes(const std::string& hex, std::vector<std::uint8_t>& out) {
    if (hex.size() % 2 != 0) {
        return false;
    }
    out.clear();
    out.reserve(hex.size() / 2);
    auto nibble = [](char ch, std::uint8_t& val) -> bool {
        if (ch >= '0' && ch <= '9') {
            val = static_cast<std::uint8_t>(ch - '0');
            return true;
        }
        if (ch >= 'a' && ch <= 'f') {
            val = static_cast<std::uint8_t>(10 + (ch - 'a'));
            return true;
        }
        if (ch >= 'A' && ch <= 'F') {
            val = static_cast<std::uint8_t>(10 + (ch - 'A'));
            return true;
        }
        return false;
    };

    for (std::size_t i = 0; i < hex.size(); i += 2) {
        std::uint8_t hi = 0;
        std::uint8_t lo = 0;
        if (!nibble(hex[i], hi) || !nibble(hex[i + 1], lo)) {
            return false;
        }
        out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
    }
    return true;
}

bool constantTimeEquals(const std::vector<std::uint8_t>& a,
                        const std::vector<std::uint8_t>& b) {
    if (a.size() != b.size()) {
        return false;
    }
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<std::uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

// ---------------------------------------------------------------------------
// Cryptographic Primitives (FIPS 180-4 SHA-256, RFC 2104 HMAC, RFC 8018 PBKDF2)
// ---------------------------------------------------------------------------

class Sha256 {
public:
    static constexpr std::size_t kDigestSize = 32;
    static constexpr std::size_t kBlockSize = 64;

    Sha256() { reset(); }

    void reset() {
        state_ = {
            0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
            0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
        };
        bitLength_ = 0;
        bufferLen_ = 0;
    }

    void update(const std::uint8_t* data, std::size_t len) {
        for (std::size_t i = 0; i < len; ++i) {
            buffer_[bufferLen_++] = data[i];
            if (bufferLen_ == kBlockSize) {
                compress(buffer_.data());
                bitLength_ += 512;
                bufferLen_ = 0;
            }
        }
    }

    void update(const std::vector<std::uint8_t>& data) {
        if (!data.empty()) {
            update(data.data(), data.size());
        }
    }

    void update(const std::string& text) {
        if (!text.empty()) {
            update(reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
        }
    }

    std::array<std::uint8_t, kDigestSize> finalize() {
        bitLength_ += static_cast<std::uint64_t>(bufferLen_) * 8u;

        buffer_[bufferLen_++] = 0x80u;
        if (bufferLen_ > 56) {
            while (bufferLen_ < kBlockSize) {
                buffer_[bufferLen_++] = 0x00u;
            }
            compress(buffer_.data());
            bufferLen_ = 0;
        }
        while (bufferLen_ < 56) {
            buffer_[bufferLen_++] = 0x00u;
        }

        for (int shift = 56; shift >= 0; shift -= 8) {
            buffer_[bufferLen_++] = static_cast<std::uint8_t>((bitLength_ >> shift) & 0xFFu);
        }
        compress(buffer_.data());

        std::array<std::uint8_t, kDigestSize> digest;
        digest.fill(0);
        for (std::size_t i = 0; i < 8; ++i) {
            digest[i * 4 + 0] = static_cast<std::uint8_t>((state_[i] >> 24) & 0xFFu);
            digest[i * 4 + 1] = static_cast<std::uint8_t>((state_[i] >> 16) & 0xFFu);
            digest[i * 4 + 2] = static_cast<std::uint8_t>((state_[i] >> 8) & 0xFFu);
            digest[i * 4 + 3] = static_cast<std::uint8_t>(state_[i] & 0xFFu);
        }
        return digest;
    }

    static std::array<std::uint8_t, kDigestSize> hash(const std::uint8_t* data, std::size_t len) {
        Sha256 ctx;
        ctx.update(data, len);
        return ctx.finalize();
    }

    static std::array<std::uint8_t, kDigestSize> hash(const std::string& text) {
        return hash(reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
    }

private:
    static inline std::uint32_t rotr(std::uint32_t x, std::uint32_t n) {
        return (x >> n) | (x << (32u - n));
    }

    void compress(const std::uint8_t block[kBlockSize]) {
        static constexpr std::array<std::uint32_t, 64> kRoundConstants = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
            0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
            0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
            0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
            0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
            0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
            0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
            0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
            0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
        };

        std::array<std::uint32_t, 64> w;
        w.fill(0);
        for (std::size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<std::uint32_t>(block[i * 4 + 0]) << 24) |
                   (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8) |
                   static_cast<std::uint32_t>(block[i * 4 + 3]);
        }
        for (std::size_t i = 16; i < 64; ++i) {
            const std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const std::uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        std::uint32_t a = state_[0];
        std::uint32_t b = state_[1];
        std::uint32_t c = state_[2];
        std::uint32_t d = state_[3];
        std::uint32_t e = state_[4];
        std::uint32_t f = state_[5];
        std::uint32_t g = state_[6];
        std::uint32_t h = state_[7];

        for (std::size_t i = 0; i < 64; ++i) {
            const std::uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const std::uint32_t ch = (e & f) ^ ((~e) & g);
            const std::uint32_t temp1 = h + S1 + ch + kRoundConstants[i] + w[i];
            const std::uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t temp2 = S0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        state_[0] += a;
        state_[1] += b;
        state_[2] += c;
        state_[3] += d;
        state_[4] += e;
        state_[5] += f;
        state_[6] += g;
        state_[7] += h;
    }

    std::array<std::uint32_t, 8> state_;
    std::array<std::uint8_t, kBlockSize> buffer_;
    std::uint64_t bitLength_ = 0;
    std::size_t bufferLen_ = 0;
};

std::array<std::uint8_t, Sha256::kDigestSize> hmacSha256(
    const std::vector<std::uint8_t>& key,
    const std::uint8_t* data,
    std::size_t dataLen) {
    std::array<std::uint8_t, Sha256::kBlockSize> keyBlock;
    keyBlock.fill(0);
    if (key.size() > Sha256::kBlockSize) {
        const auto hashed = Sha256::hash(key.data(), key.size());
        std::copy(hashed.begin(), hashed.end(), keyBlock.begin());
    } else {
        std::copy(key.begin(), key.end(), keyBlock.begin());
    }

    std::array<std::uint8_t, Sha256::kBlockSize> iPad;
    std::array<std::uint8_t, Sha256::kBlockSize> oPad;
    iPad.fill(0);
    oPad.fill(0);
    for (std::size_t i = 0; i < Sha256::kBlockSize; ++i) {
        iPad[i] = static_cast<std::uint8_t>(keyBlock[i] ^ 0x36u);
        oPad[i] = static_cast<std::uint8_t>(keyBlock[i] ^ 0x5cu);
    }

    Sha256 inner;
    inner.update(iPad.data(), iPad.size());
    if (dataLen > 0) {
        inner.update(data, dataLen);
    }
    const auto innerDigest = inner.finalize();

    Sha256 outer;
    outer.update(oPad.data(), oPad.size());
    outer.update(innerDigest.data(), innerDigest.size());
    return outer.finalize();
}

std::vector<std::uint8_t> pbkdf2HmacSha256(
    const std::string& password,
    const std::vector<std::uint8_t>& salt,
    std::uint32_t iterations,
    std::size_t dkLen) {
    if (iterations == 0 || dkLen == 0) {
        throw std::invalid_argument("PBKDF2 iterations and derived key length must be positive.");
    }

    const std::vector<std::uint8_t> keyBytes(password.begin(), password.end());
    std::vector<std::uint8_t> derived;
    derived.reserve(dkLen);

    const std::size_t numBlocks = (dkLen + Sha256::kDigestSize - 1) / Sha256::kDigestSize;
    for (std::uint32_t blockIndex = 1; blockIndex <= numBlocks; ++blockIndex) {
        std::vector<std::uint8_t> saltAndIndex = salt;
        saltAndIndex.push_back(static_cast<std::uint8_t>((blockIndex >> 24) & 0xFFu));
        saltAndIndex.push_back(static_cast<std::uint8_t>((blockIndex >> 16) & 0xFFu));
        saltAndIndex.push_back(static_cast<std::uint8_t>((blockIndex >> 8) & 0xFFu));
        saltAndIndex.push_back(static_cast<std::uint8_t>(blockIndex & 0xFFu));

        auto u = hmacSha256(keyBytes, saltAndIndex.data(), saltAndIndex.size());
        auto t = u;

        for (std::uint32_t iter = 2; iter <= iterations; ++iter) {
            u = hmacSha256(keyBytes, u.data(), u.size());
            for (std::size_t i = 0; i < t.size(); ++i) {
                t[i] ^= u[i];
            }
        }

        const std::size_t needed = std::min(Sha256::kDigestSize, dkLen - derived.size());
        derived.insert(derived.end(), t.begin(), t.begin() + static_cast<std::ptrdiff_t>(needed));
    }

    return derived;
}

std::vector<std::uint8_t> generateRandomSalt(std::size_t numBytes) {
    static std::uint64_t counter = 0;
    ++counter;

    std::random_device rd;
    std::ostringstream entropy;
    for (int i = 0; i < 8; ++i) {
        entropy << rd() << ':';
    }
    const auto nowNs = std::chrono::high_resolution_clock::now().time_since_epoch().count();
    entropy << nowNs << ':' << counter << ':' << reinterpret_cast<std::uintptr_t>(&counter);

    const auto digest = Sha256::hash(entropy.str());
    std::vector<std::uint8_t> salt(numBytes);
    for (std::size_t i = 0; i < numBytes; ++i) {
        salt[i] = digest[i % digest.size()];
    }
    return salt;
}

std::string hashPassword(const std::string& password) {
    const auto salt = generateRandomSalt(kSaltBytes);
    const auto derived = pbkdf2HmacSha256(password, salt, kPbkdf2Iterations, kKeyBytes);

    std::ostringstream oss;
    oss << "pbkdf2_sha256$" << kPbkdf2Iterations << '$'
        << bytesToHex(salt.data(), salt.size()) << '$'
        << bytesToHex(derived.data(), derived.size());
    return oss.str();
}

bool verifyPasswordHash(const std::string& password, const std::string& encodedHash) {
    const auto parts = split(encodedHash, '$');
    if (parts.size() != 4 || parts[0] != "pbkdf2_sha256") {
        return false;
    }

    std::uint32_t iterations = 0;
    try {
        std::size_t pos = 0;
        const unsigned long parsed = std::stoul(parts[1], &pos, 10);
        if (pos != parts[1].size() || parsed == 0 || parsed > 5000000UL) {
            return false;
        }
        iterations = static_cast<std::uint32_t>(parsed);
    } catch (...) {
        return false;
    }

    std::vector<std::uint8_t> salt;
    std::vector<std::uint8_t> expectedKey;
    if (!hexToBytes(parts[2], salt) || !hexToBytes(parts[3], expectedKey) ||
        salt.empty() || expectedKey.empty()) {
        return false;
    }

    const auto actualKey = pbkdf2HmacSha256(password, salt, iterations, expectedKey.size());
    return constantTimeEquals(actualKey, expectedKey);
}

// ---------------------------------------------------------------------------
// Data Model & Validation
// ---------------------------------------------------------------------------

struct UserRecord {
    std::string username;
    std::string passwordHash;
    std::string createdAtUtc;
};

struct AuthResult {
    bool success;
    std::string message;

    AuthResult() : success(false) {}
    AuthResult(bool ok, std::string msg) : success(ok), message(std::move(msg)) {}
};

AuthResult validateUsername(const std::string& rawUsername) {
    const std::string username = trim(rawUsername);
    if (username.empty()) {
        return {false, "Username cannot be empty."};
    }
    if (username != rawUsername) {
        return {false, "Username must not start or end with whitespace."};
    }
    if (username.size() < kMinUsernameLen || username.size() > kMaxUsernameLen) {
        return {false, "Username must be between 3 and 24 characters long."};
    }
    if (!std::isalnum(static_cast<unsigned char>(username.front()))) {
        return {false, "Username must start with a letter or digit."};
    }

    char prev = '\0';
    for (unsigned char ch : username) {
        const bool isAllowed = std::isalnum(ch) || ch == '_' || ch == '-' || ch == '.';
        if (!isAllowed) {
            return {false,
                    "Username may only contain letters, digits, '_', '-', and '.' (no spaces or '|')."};
        }
        if ((ch == '.' || ch == '_' || ch == '-') && ch == prev) {
            return {false, "Username cannot contain consecutive special characters."};
        }
        prev = static_cast<char>(ch);
    }

    if (username.back() == '.') {
        return {false, "Username cannot end with a period."};
    }

    return {true, "Valid username."};
}

AuthResult validatePassword(const std::string& password, const std::string& username = "") {
    if (password.empty()) {
        return {false, "Password cannot be empty."};
    }
    if (password.size() < kMinPasswordLen || password.size() > kMaxPasswordLen) {
        return {false, "Password must be between 8 and 64 characters long."};
    }

    bool hasUpper = false;
    bool hasLower = false;
    bool hasDigit = false;
    bool hasSpecial = false;

    for (unsigned char ch : password) {
        if (ch < 0x20 || ch == 0x7F) {
            return {false, "Password cannot contain control characters."};
        }
        if (std::isspace(ch)) {
            return {false, "Password cannot contain whitespace."};
        }
        if (std::isupper(ch)) {
            hasUpper = true;
        } else if (std::islower(ch)) {
            hasLower = true;
        } else if (std::isdigit(ch)) {
            hasDigit = true;
        } else {
            hasSpecial = true;
        }
    }

    std::vector<std::string> missing;
    if (!hasUpper) {
        missing.emplace_back("1 uppercase letter");
    }
    if (!hasLower) {
        missing.emplace_back("1 lowercase letter");
    }
    if (!hasDigit) {
        missing.emplace_back("1 digit");
    }
    if (!hasSpecial) {
        missing.emplace_back("1 special character (e.g. !@#$%^&*)");
    }

    if (!missing.empty()) {
        std::ostringstream oss;
        oss << "Password is too weak. Missing at least: ";
        for (std::size_t i = 0; i < missing.size(); ++i) {
            if (i > 0) {
                oss << ", ";
            }
            oss << missing[i];
        }
        oss << '.';
        return {false, oss.str()};
    }

    if (!username.empty() && toLower(password) == toLower(username)) {
        return {false, "Password cannot be the same as your username."};
    }

    return {true, "Valid password."};
}

// ---------------------------------------------------------------------------
// File Persistence (Database File)
// ---------------------------------------------------------------------------

bool loadUsers(const std::string& dbPath, std::vector<UserRecord>& outUsers, bool& fileExists) {
    outUsers.clear();
    std::ifstream in(dbPath);
    if (!in.is_open()) {
        fileExists = false;
        return true;  // Missing DB is treated as an empty user store.
    }
    fileExists = true;

    std::string line;
    while (std::getline(in, line)) {
        const std::string cleaned = trim(line);
        if (cleaned.empty() || cleaned[0] == '#') {
            continue;
        }
        const auto fields = split(cleaned, '|');
        if (fields.size() != 3 || fields[0].empty() || fields[1].empty()) {
            continue;
        }
        outUsers.push_back(UserRecord{fields[0], fields[1], fields[2]});
    }
    return !in.bad();
}

bool saveUsers(const std::string& dbPath, const std::vector<UserRecord>& users) {
    const std::string tempPath = dbPath + ".tmp";
    {
        std::ofstream out(tempPath, std::ios::trunc);
        if (!out.is_open()) {
            return false;
        }
        out << "# CodeAlpha Login & Registration Credential Store\n";
        out << "# Format: username|pbkdf2_sha256$iterations$salt_hex$hash_hex|created_utc\n";
        for (const auto& user : users) {
            out << user.username << '|' << user.passwordHash << '|' << user.createdAtUtc << '\n';
        }
        out.flush();
        if (!out.good()) {
            return false;
        }
    }

    std::remove(dbPath.c_str());
    if (std::rename(tempPath.c_str(), dbPath.c_str()) != 0) {
        // Fallback direct write if rename across filesystems/locks fails
        std::ofstream out(dbPath, std::ios::trunc);
        if (!out.is_open()) {
            return false;
        }
        out << "# CodeAlpha Login & Registration Credential Store\n";
        out << "# Format: username|pbkdf2_sha256$iterations$salt_hex$hash_hex|created_utc\n";
        for (const auto& user : users) {
            out << user.username << '|' << user.passwordHash << '|' << user.createdAtUtc << '\n';
        }
        std::remove(tempPath.c_str());
        return out.good();
    }
    return true;
}

const UserRecord* findUserCaseInsensitive(const std::vector<UserRecord>& users,
                                          const std::string& username) {
    const std::string target = toLower(username);
    for (const auto& user : users) {
        if (toLower(user.username) == target) {
            return &user;
        }
    }
    return nullptr;
}

bool usernameExists(const std::string& username, const std::string& dbPath = kDefaultDbPath) {
    std::vector<UserRecord> users;
    bool fileExists = false;
    if (!loadUsers(dbPath, users, fileExists)) {
        return false;
    }
    return findUserCaseInsensitive(users, trim(username)) != nullptr;
}

// ---------------------------------------------------------------------------
// Core Registration & Login Functions
// ---------------------------------------------------------------------------

AuthResult registerUser(const std::string& username,
                        const std::string& password,
                        const std::string& dbPath = kDefaultDbPath) {
    const AuthResult userCheck = validateUsername(username);
    if (!userCheck.success) {
        return userCheck;
    }

    const AuthResult passCheck = validatePassword(password, username);
    if (!passCheck.success) {
        return passCheck;
    }

    std::vector<UserRecord> users;
    bool fileExists = false;
    if (!loadUsers(dbPath, users, fileExists)) {
        return {false, "Failed to read the credential database file."};
    }

    if (findUserCaseInsensitive(users, username) != nullptr) {
        return {false, "Username '" + username + "' is already registered. Please choose another."};
    }

    UserRecord record;
    record.username = username;
    record.passwordHash = hashPassword(password);
    record.createdAtUtc = currentUtcTimestamp();
    users.push_back(std::move(record));

    if (!saveUsers(dbPath, users)) {
        return {false, "Failed to write credentials to '" + dbPath + "'."};
    }

    return {true, "Registration successful! Account '" + username + "' has been created."};
}

AuthResult loginUser(const std::string& username,
                     const std::string& password,
                     const std::string& dbPath = kDefaultDbPath) {
    const std::string cleanedUsername = trim(username);
    if (cleanedUsername.empty()) {
        return {false, "Username cannot be empty."};
    }
    if (password.empty()) {
        return {false, "Password cannot be empty."};
    }

    std::vector<UserRecord> users;
    bool fileExists = false;
    if (!loadUsers(dbPath, users, fileExists)) {
        return {false, "Failed to read the credential database file."};
    }

    if (!fileExists || users.empty()) {
        return {false, "No registered users found. Please register an account first."};
    }

    const UserRecord* user = findUserCaseInsensitive(users, cleanedUsername);
    if (user == nullptr || !verifyPasswordHash(password, user->passwordHash)) {
        return {false, "Invalid username or password."};
    }

    return {true, "Login successful! Welcome back, " + user->username + "."};
}

AuthResult changePassword(const std::string& username,
                          const std::string& currentPassword,
                          const std::string& newPassword,
                          const std::string& dbPath = kDefaultDbPath) {
    const std::string cleanedUsername = trim(username);
    if (cleanedUsername.empty() || currentPassword.empty()) {
        return {false, "Username and current password are required."};
    }

    const AuthResult passCheck = validatePassword(newPassword, cleanedUsername);
    if (!passCheck.success) {
        return passCheck;
    }
    if (currentPassword == newPassword) {
        return {false, "New password must be different from your current password."};
    }

    std::vector<UserRecord> users;
    bool fileExists = false;
    if (!loadUsers(dbPath, users, fileExists) || !fileExists || users.empty()) {
        return {false, "No registered users found."};
    }

    const std::string target = toLower(cleanedUsername);
    UserRecord* matched = nullptr;
    for (auto& user : users) {
        if (toLower(user.username) == target) {
            matched = &user;
            break;
        }
    }

    if (matched == nullptr || !verifyPasswordHash(currentPassword, matched->passwordHash)) {
        return {false, "Current username or password is incorrect."};
    }

    matched->passwordHash = hashPassword(newPassword);
    if (!saveUsers(dbPath, users)) {
        return {false, "Failed to save updated credentials."};
    }

    return {true, "Password updated successfully for '" + matched->username + "'."};
}

// ---------------------------------------------------------------------------
// Interactive Console UI
// ---------------------------------------------------------------------------

std::string promptRaw(const std::string& prompt) {
    std::cout << prompt;
    std::string line;
    if (!std::getline(std::cin, line)) {
        throw std::runtime_error("Input stream closed.");
    }
    if (!line.empty() && line.back() == '\r') {
        line.pop_back();
    }
    return line;
}

void printBanner() {
    std::cout << "====================================================\n";
    std::cout << "   CodeAlpha - Login and Registration System (C++17)\n";
    std::cout << "====================================================\n";
}

void printMenu() {
    std::cout << "\nChoose an option:\n";
    std::cout << "  1. Register a new account\n";
    std::cout << "  2. Login\n";
    std::cout << "  3. Change password\n";
    std::cout << "  4. Check username availability\n";
    std::cout << "  5. Exit\n";
}

void handleRegisterInteractive(const std::string& dbPath) {
    std::cout << "\n--- User Registration ---\n";
    std::cout << "Rules:\n";
    std::cout << "  - Username: 3-24 chars (letters, digits, '_', '-', '.'), starts with letter/digit\n";
    std::cout << "  - Password: 8-64 chars, must include uppercase, lowercase, digit, and special char\n\n";

    const std::string username = promptRaw("Enter username: ");
    const std::string password = promptRaw("Enter password: ");
    const std::string confirm = promptRaw("Confirm password: ");

    if (password != confirm) {
        std::cout << "[Error] Passwords do not match.\n";
        return;
    }

    const AuthResult result = registerUser(username, password, dbPath);
    std::cout << (result.success ? "[Success] " : "[Error] ") << result.message << '\n';
}

void handleLoginInteractive(const std::string& dbPath, int& consecutiveFailures) {
    std::cout << "\n--- User Login ---\n";
    const std::string username = promptRaw("Enter username: ");
    const std::string password = promptRaw("Enter password: ");

    const AuthResult result = loginUser(username, password, dbPath);
    if (result.success) {
        consecutiveFailures = 0;
        std::cout << "[Success] " << result.message << '\n';
    } else {
        ++consecutiveFailures;
        std::cout << "[Error] " << result.message << '\n';
        if (consecutiveFailures >= 3) {
            std::cout << "[Notice] Multiple failed login attempts detected (" << consecutiveFailures
                      << "). Verify your username and password.\n";
        }
    }
}

void handleChangePasswordInteractive(const std::string& dbPath) {
    std::cout << "\n--- Change Password ---\n";
    const std::string username = promptRaw("Enter username: ");
    const std::string currentPw = promptRaw("Enter current password: ");
    const std::string newPw = promptRaw("Enter new password: ");
    const std::string confirmPw = promptRaw("Confirm new password: ");

    if (newPw != confirmPw) {
        std::cout << "[Error] New passwords do not match.\n";
        return;
    }

    const AuthResult result = changePassword(username, currentPw, newPw, dbPath);
    std::cout << (result.success ? "[Success] " : "[Error] ") << result.message << '\n';
}

void handleCheckAvailabilityInteractive(const std::string& dbPath) {
    std::cout << "\n--- Check Username Availability ---\n";
    const std::string username = promptRaw("Enter username to check: ");
    const AuthResult check = validateUsername(username);
    if (!check.success) {
        std::cout << "[Invalid] " << check.message << '\n';
        return;
    }
    if (usernameExists(username, dbPath)) {
        std::cout << "[Unavailable] Username '" << username << "' is already taken.\n";
    } else {
        std::cout << "[Available] Username '" << username << "' is available!\n";
    }
}

// ---------------------------------------------------------------------------
// Built-in Self-Test Suite (--test)
// ---------------------------------------------------------------------------

int runSelfTests() {
    int failures = 0;
    auto expect = [&failures](bool condition, const std::string& name) {
        if (!condition) {
            std::cerr << "[FAIL] " << name << '\n';
            ++failures;
        } else {
            std::cout << "[PASS] " << name << '\n';
        }
    };

    // 1. Cryptographic test vectors
    {
        const auto d = Sha256::hash("abc");
        expect(bytesToHex(d.data(), d.size()) ==
                   "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
               "SHA-256('abc') FIPS 180-4 vector");
    }
    {
        const std::vector<std::uint8_t> key(20, 0x0bu);
        const std::string data = "Hi There";
        const auto mac = hmacSha256(
            key, reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
        expect(bytesToHex(mac.data(), mac.size()) ==
                   "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
               "HMAC-SHA256 RFC 4231 test case 1");
    }
    {
        const std::string saltStr = "salt";
        const std::vector<std::uint8_t> salt(saltStr.begin(), saltStr.end());
        const auto dk = pbkdf2HmacSha256("password", salt, 4096, 32);
        expect(bytesToHex(dk.data(), dk.size()) ==
                   "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
               "PBKDF2-HMAC-SHA256 RFC 6070 vector");
    }

    // 2. Auth workflow tests using temporary DB file
    const std::string testDb = "test_users_tmp.db";
    std::remove(testDb.c_str());

    expect(!loginUser("alice", "StrongPass!1", testDb).success,
           "Login fails when database has no users");
    expect(!registerUser("ab", "StrongPass!1", testDb).success,
           "Reject short username");
    expect(!registerUser("bad|user", "StrongPass!1", testDb).success,
           "Reject username with delimiter");
    expect(!registerUser("alice", "weak", testDb).success,
           "Reject weak password");

    const AuthResult reg1 = registerUser("Alice_01", "StrongPass!1", testDb);
    expect(reg1.success, "Register valid user Alice_01");
    expect(!registerUser("alice_01", "AnotherPass!2", testDb).success,
           "Reject duplicate username (case-insensitive)");

    // Ensure plaintext password is never written to disk
    {
        std::ifstream in(testDb);
        std::ostringstream contents;
        contents << in.rdbuf();
        const std::string text = contents.str();
        expect(text.find("StrongPass!1") == std::string::npos,
               "Database file does not store plaintext password");
        expect(text.find("pbkdf2_sha256$") != std::string::npos,
               "Database file stores salted PBKDF2-SHA256 hash");
    }

    expect(loginUser("Alice_01", "StrongPass!1", testDb).success,
           "Login succeeds with correct credentials");
    expect(loginUser("alice_01", "StrongPass!1", testDb).success,
           "Login succeeds with case-insensitive username");
    expect(!loginUser("Alice_01", "WrongPass!1", testDb).success,
           "Login fails with wrong password");
    expect(!loginUser("unknown_user", "StrongPass!1", testDb).success,
           "Login fails for unknown user");

    expect(changePassword("Alice_01", "StrongPass!1", "NewStrong!2", testDb).success,
           "Change password succeeds with valid current password");
    expect(!loginUser("Alice_01", "StrongPass!1", testDb).success,
           "Old password rejected after password change");
    expect(loginUser("Alice_01", "NewStrong!2", testDb).success,
           "New password accepted after password change");

    std::remove(testDb.c_str());
    std::cout << "\nSelf-test summary: " << (failures == 0 ? "ALL PASSED" : "FAILED")
              << " (" << failures << " failure(s))\n";
    return failures == 0 ? 0 : 1;
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc > 1 && std::string(argv[1]) == "--test") {
        return runSelfTests();
    }

    const std::string dbPath = kDefaultDbPath;
    int consecutiveFailures = 0;

    printBanner();
    std::cout << "Credential database file: " << dbPath << '\n';

    try {
        while (true) {
            printMenu();
            const std::string choice = trim(promptRaw("Select option (1-5): "));

            if (choice == "1") {
                handleRegisterInteractive(dbPath);
            } else if (choice == "2") {
                handleLoginInteractive(dbPath, consecutiveFailures);
            } else if (choice == "3") {
                handleChangePasswordInteractive(dbPath);
            } else if (choice == "4") {
                handleCheckAvailabilityInteractive(dbPath);
            } else if (choice == "5") {
                std::cout << "Goodbye!\n";
                break;
            } else {
                std::cout << "[Error] Invalid selection. Please choose a number from 1 to 5.\n";
            }
        }
    } catch (const std::exception& ex) {
        std::cerr << "\nExiting: " << ex.what() << '\n';
        return 1;
    }

    return 0;
}
