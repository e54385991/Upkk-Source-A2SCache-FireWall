#include "query_protocol.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <string_view>
#include <system_error>
#include <utility>

namespace linux_filter {
namespace {

constexpr std::array<std::uint8_t, 4> connectionless_header{0xff, 0xff, 0xff, 0xff};
constexpr std::array<std::uint8_t, 4> split_header{0xfe, 0xff, 0xff, 0xff};
constexpr std::string_view info_signature{"Source Engine Query\0", 20};

bool starts_with(std::span<const std::uint8_t> payload, std::span<const std::uint8_t> prefix)
{
    return payload.size() >= prefix.size() &&
           std::equal(prefix.begin(), prefix.end(), payload.begin());
}

std::uint32_t load_u32(const std::uint8_t *bytes)
{
    return static_cast<std::uint32_t>(bytes[0]) |
           (static_cast<std::uint32_t>(bytes[1]) << 8U) |
           (static_cast<std::uint32_t>(bytes[2]) << 16U) |
           (static_cast<std::uint32_t>(bytes[3]) << 24U);
}

class Cursor {
public:
    explicit Cursor(std::span<const std::uint8_t> bytes, std::size_t position = 0)
        : bytes_(bytes), position_(position)
    {
    }

    bool read_u8(std::uint8_t &value)
    {
        if (!available(1))
            return false;
        value = bytes_[position_++];
        return true;
    }

    bool read_u16(std::uint16_t &value)
    {
        if (!available(2))
            return false;
        value = static_cast<std::uint16_t>(bytes_[position_]) |
                static_cast<std::uint16_t>(bytes_[position_ + 1] << 8U);
        position_ += 2;
        return true;
    }

    bool skip(std::size_t count)
    {
        if (!available(count))
            return false;
        position_ += count;
        return true;
    }

    bool read_cstring(std::string_view &value)
    {
        const auto begin = bytes_.begin() + static_cast<std::ptrdiff_t>(position_);
        const auto end = std::find(begin, bytes_.end(), 0);
        if (end == bytes_.end())
            return false;
        value = std::string_view(reinterpret_cast<const char *>(bytes_.data() + position_),
                                 static_cast<std::size_t>(end - begin));
        position_ += static_cast<std::size_t>(end - begin) + 1;
        return true;
    }

    bool done() const
    {
        return position_ == bytes_.size();
    }

private:
    bool available(std::size_t count) const
    {
        return count <= bytes_.size() - position_;
    }

    std::span<const std::uint8_t> bytes_;
    std::size_t position_;
};

ResponseValidationResult invalid(std::string message)
{
    ResponseValidationResult result;
    result.error = std::move(message);
    return result;
}

bool ascii_equal_case_insensitive(std::string_view left, std::string_view right)
{
    if (left.size() != right.size())
        return false;
    for (std::size_t index = 0; index < left.size(); ++index) {
        auto lhs = static_cast<unsigned char>(left[index]);
        auto rhs = static_cast<unsigned char>(right[index]);
        if (lhs >= 'A' && lhs <= 'Z')
            lhs = static_cast<unsigned char>(lhs + ('a' - 'A'));
        if (rhs >= 'A' && rhs <= 'Z')
            rhs = static_cast<unsigned char>(rhs + ('a' - 'A'));
        if (lhs != rhs)
            return false;
    }
    return true;
}

std::optional<std::uint16_t> parse_port(std::string_view text)
{
    unsigned value = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
    if (text.empty() || result.ec != std::errc{} || result.ptr != text.data() + text.size() ||
        value == 0 || value > 65535)
        return std::nullopt;
    return static_cast<std::uint16_t>(value);
}

bool metadata_compatible(
    std::string_view key,
    std::string_view value,
    const ResponseExpectations &expected)
{
    if (ascii_equal_case_insensitive(key, "hostport")) {
        if (!expected.port)
            return true;
        const auto port = parse_port(value);
        return port && *port == *expected.port;
    }

    if (!ascii_equal_case_insensitive(key, "ip") &&
        !ascii_equal_case_insensitive(key, "net_public_adr"))
        return true;
    if (!expected.ip && !expected.port)
        return true;

    std::string_view address = value;
    std::optional<std::uint16_t> port;
    const auto delimiter = value.rfind(':');
    if (delimiter != std::string_view::npos) {
        address = value.substr(0, delimiter);
        port = parse_port(value.substr(delimiter + 1));
        if (!port)
            return false;
    }

    if (address.empty())
        return false;
    if (expected.ip && address != *expected.ip)
        return false;
    return !expected.port || !port || *port == *expected.port;
}

ResponseValidationResult validate_info(
    std::span<const std::uint8_t> payload,
    const ResponseExpectations &expected)
{
    Cursor cursor(payload, 5);
    std::uint8_t ignored_u8 = 0;
    std::uint16_t ignored_u16 = 0;
    std::string_view ignored_string;

    if (!cursor.read_u8(ignored_u8))
        return invalid("INFO protocol byte is truncated");
    for (int index = 0; index < 4; ++index) {
        if (!cursor.read_cstring(ignored_string))
            return invalid("INFO string is unterminated");
    }
    if (!cursor.read_u16(ignored_u16) || !cursor.skip(7) ||
        !cursor.read_cstring(ignored_string))
        return invalid("INFO fixed fields are truncated");

    ResponseValidationResult result;
    if (cursor.done()) {
        result.valid = true;
        return result;
    }

    std::uint8_t edf = 0;
    if (!cursor.read_u8(edf))
        return invalid("INFO EDF is truncated");
    constexpr std::uint8_t known_edf = 0x80 | 0x10 | 0x40 | 0x20 | 0x01;
    if ((edf & static_cast<std::uint8_t>(~known_edf)) != 0)
        return invalid("INFO EDF contains unknown bits");

    if ((edf & 0x80) != 0) {
        std::uint16_t port = 0;
        if (!cursor.read_u16(port))
            return invalid("INFO EDF port is truncated");
        result.advertised_port = port;
    }
    if ((edf & 0x10) != 0 && !cursor.skip(8))
        return invalid("INFO EDF Steam ID is truncated");
    if ((edf & 0x40) != 0 &&
        (!cursor.skip(2) || !cursor.read_cstring(ignored_string)))
        return invalid("INFO EDF spectator data is truncated");
    if ((edf & 0x20) != 0 && !cursor.read_cstring(ignored_string))
        return invalid("INFO EDF keywords are truncated");
    if ((edf & 0x01) != 0 && !cursor.skip(8))
        return invalid("INFO EDF game ID is truncated");
    if (!cursor.done())
        return invalid("INFO response has trailing bytes");
    if (result.advertised_port && expected.port &&
        *result.advertised_port != *expected.port)
        return invalid("INFO advertised port is incompatible");

    result.valid = true;
    return result;
}

ResponseValidationResult validate_player(std::span<const std::uint8_t> payload)
{
    Cursor cursor(payload, 5);
    std::uint8_t count = 0;
    if (!cursor.read_u8(count))
        return invalid("PLAYER count is truncated");

    std::string_view name;
    for (unsigned index = 0; index < count; ++index) {
        if (!cursor.skip(1) || !cursor.read_cstring(name) || !cursor.skip(8))
            return invalid("PLAYER entry is truncated");
    }
    if (!cursor.done())
        return invalid("PLAYER response has trailing bytes");

    ResponseValidationResult result;
    result.valid = true;
    return result;
}

ResponseValidationResult validate_rules(
    std::span<const std::uint8_t> payload,
    const ResponseExpectations &expected)
{
    Cursor cursor(payload, 5);
    std::uint16_t count = 0;
    if (!cursor.read_u16(count))
        return invalid("RULES count is truncated");

    std::string_view key;
    std::string_view value;
    for (unsigned index = 0; index < count; ++index) {
        if (!cursor.read_cstring(key) || !cursor.read_cstring(value))
            return invalid("RULES pair is truncated");
        if (!metadata_compatible(key, value, expected))
            return invalid("RULES endpoint metadata is incompatible");
    }
    if (!cursor.done())
        return invalid("RULES response has trailing bytes");

    ResponseValidationResult result;
    result.valid = true;
    return result;
}

} // namespace

QueryParseResult parse_query_request(std::span<const std::uint8_t> payload)
{
    QueryParseResult result;
    if (payload.size() < 5 || !starts_with(payload, connectionless_header))
        return result;

    if (payload[4] == 0x54) {
        constexpr std::size_t base_size = 5 + info_signature.size();
        if (payload.size() < base_size ||
            !std::equal(info_signature.begin(), info_signature.end(), payload.begin() + 5))
            return result;

        result.classified = true;
        result.kind = QueryKind::INFO;
        result.cache_eligible = payload.size() == base_size || payload.size() == base_size + 4;
        if (payload.size() >= base_size + 4)
            result.challenge = load_u32(payload.data() + base_size);
        return result;
    }

    if (payload[4] != 0x55 && payload[4] != 0x56)
        return result;
    if (payload.size() < 9)
        return result;

    result.classified = true;
    result.kind = payload[4] == 0x55 ? QueryKind::PLAYER : QueryKind::RULES;
    result.cache_eligible = payload.size() == 9;
    result.challenge = load_u32(payload.data() + 5);
    return result;
}

std::optional<std::uint32_t> parse_s2c_challenge(std::span<const std::uint8_t> payload)
{
    if (payload.size() != 9 || !starts_with(payload, connectionless_header) || payload[4] != 0x41)
        return std::nullopt;
    return load_u32(payload.data() + 5);
}

ResponseValidationResult validate_query_response(
    QueryKind expected_kind,
    std::span<const std::uint8_t> payload,
    const ResponseExpectations &expectations)
{
    if (starts_with(payload, split_header)) {
        auto result = invalid("split response is not cacheable");
        result.split = true;
        return result;
    }
    if (payload.size() < 5 || !starts_with(payload, connectionless_header))
        return invalid("response connectionless header is invalid");

    std::uint8_t expected_type = 0;
    switch (expected_kind) {
    case QueryKind::INFO:
        expected_type = 0x49;
        break;
    case QueryKind::PLAYER:
        expected_type = 0x44;
        break;
    case QueryKind::RULES:
        expected_type = 0x45;
        break;
    }
    if (payload[4] != expected_type)
        return invalid("response type does not match query kind");

    switch (expected_kind) {
    case QueryKind::INFO:
        return validate_info(payload, expectations);
    case QueryKind::PLAYER:
        return validate_player(payload);
    case QueryKind::RULES:
        return validate_rules(payload, expectations);
    }
    return invalid("unsupported query kind");
}

} // namespace linux_filter
