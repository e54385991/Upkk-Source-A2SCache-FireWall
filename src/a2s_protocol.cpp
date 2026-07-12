#include "a2s_protocol.hpp"

#include <algorithm>
#include <charconv>
#include <cctype>
#include <cstring>
#include <limits>
#include <string_view>

namespace linux_filter::a2s {
namespace {

constexpr std::uint8_t header[] = {0xff, 0xff, 0xff, 0xff};

class Cursor {
public:
    explicit Cursor(std::span<const std::uint8_t> data) : data_(data) {}

    bool read_u8(std::uint8_t &value)
    {
        if (offset_ >= data_.size())
            return false;
        value = data_[offset_++];
        return true;
    }

    bool skip(std::size_t count)
    {
        if (count > data_.size() - offset_)
            return false;
        offset_ += count;
        return true;
    }

    bool read_u16(std::uint16_t &value)
    {
        if (data_.size() - offset_ < 2)
            return false;
        value = static_cast<std::uint16_t>(data_[offset_]) |
                static_cast<std::uint16_t>(data_[offset_ + 1]) << 8;
        offset_ += 2;
        return true;
    }

    bool read_string(std::string_view &value)
    {
        const auto begin = data_.begin() + static_cast<std::ptrdiff_t>(offset_);
        const auto end = std::find(begin, data_.end(), 0);
        if (end == data_.end())
            return false;
        value = std::string_view(reinterpret_cast<const char *>(&*begin),
                                 static_cast<std::size_t>(end - begin));
        offset_ += static_cast<std::size_t>(end - begin) + 1;
        return true;
    }

    [[nodiscard]] bool done() const { return offset_ == data_.size(); }

private:
    std::span<const std::uint8_t> data_;
    std::size_t offset_{0};
};

bool starts_with(std::span<const std::uint8_t> data, const std::uint8_t *prefix,
                 std::size_t length)
{
    return data.size() >= length && std::memcmp(data.data(), prefix, length) == 0;
}

std::string lower(std::string_view value)
{
    std::string result(value);
    std::transform(result.begin(), result.end(), result.begin(), [](unsigned char character) {
        return static_cast<char>(std::tolower(character));
    });
    return result;
}

bool parse_port(std::string_view value, std::uint16_t &port)
{
    unsigned number = 0;
    const auto result = std::from_chars(value.data(), value.data() + value.size(), number);
    if (result.ec != std::errc{} || result.ptr != value.data() + value.size() ||
        number == 0 || number > std::numeric_limits<std::uint16_t>::max())
        return false;
    port = static_cast<std::uint16_t>(number);
    return true;
}

bool address_matches(std::string_view value, const std::string &frontend_ip,
                     std::uint16_t frontend_port)
{
    if (value == frontend_ip)
        return true;
    const std::string expected = frontend_ip + ":" + std::to_string(frontend_port);
    return value == expected;
}

ResponseResult validate_info(std::span<const std::uint8_t> payload,
                             std::uint16_t frontend_port)
{
    Cursor cursor(payload.subspan(5));
    std::uint8_t byte = 0;
    std::uint16_t word = 0;
    std::string_view text;

    if (!cursor.read_u8(byte))
        return {ResponseKind::invalid, {}, "INFO 缺少协议版本"};
    for (int index = 0; index < 4; ++index) {
        if (!cursor.read_string(text))
            return {ResponseKind::invalid, {}, "INFO 字符串越界"};
    }
    if (!cursor.read_u16(word) || !cursor.skip(7) || !cursor.read_string(text))
        return {ResponseKind::invalid, {}, "INFO 固定字段越界"};
    if (cursor.done())
        return {ResponseKind::valid, {}, {}};
    std::uint8_t edf = 0;
    if (!cursor.read_u8(edf))
        return {ResponseKind::invalid, {}, "INFO EDF 越界"};
    if (edf & 0x80U) {
        if (!cursor.read_u16(word))
            return {ResponseKind::invalid, {}, "INFO EDF port 越界"};
        if (word != frontend_port)
            return {ResponseKind::metadata_mismatch, {}, "INFO EDF port 与 frontend 不一致"};
    }
    if ((edf & 0x10U) && !cursor.skip(8))
        return {ResponseKind::invalid, {}, "INFO SteamID 越界"};
    if (edf & 0x40U) {
        if (!cursor.read_u16(word) || !cursor.read_string(text))
            return {ResponseKind::invalid, {}, "INFO spectator 字段越界"};
    }
    if ((edf & 0x20U) && !cursor.read_string(text))
        return {ResponseKind::invalid, {}, "INFO keywords 越界"};
    if ((edf & 0x01U) && !cursor.skip(8))
        return {ResponseKind::invalid, {}, "INFO game ID 越界"};
    return cursor.done() ? ResponseResult{ResponseKind::valid, {}, {}}
                         : ResponseResult{ResponseKind::invalid, {}, "INFO 存在未知尾部字段"};
}

ResponseResult validate_player(std::span<const std::uint8_t> payload)
{
    Cursor cursor(payload.subspan(5));
    std::uint8_t count = 0;
    std::uint8_t ignored = 0;
    std::string_view name;
    if (!cursor.read_u8(count))
        return {ResponseKind::invalid, {}, "PLAYER 缺少玩家数"};
    for (std::uint16_t index = 0; index < count; ++index) {
        if (!cursor.read_u8(ignored) || !cursor.read_string(name) || !cursor.skip(8))
            return {ResponseKind::invalid, {}, "PLAYER 条目越界"};
    }
    return cursor.done() ? ResponseResult{ResponseKind::valid, {}, {}}
                         : ResponseResult{ResponseKind::invalid, {}, "PLAYER 存在尾部数据"};
}

ResponseResult validate_rules(std::span<const std::uint8_t> payload,
                              const std::string &frontend_ip,
                              std::uint16_t frontend_port)
{
    Cursor cursor(payload.subspan(5));
    std::uint16_t count = 0;
    std::string_view key;
    std::string_view value;
    if (!cursor.read_u16(count))
        return {ResponseKind::invalid, {}, "RULES 缺少规则数"};
    for (std::uint32_t index = 0; index < count; ++index) {
        if (!cursor.read_string(key) || !cursor.read_string(value))
            return {ResponseKind::invalid, {}, "RULES 条目越界"};
        const std::string normalized = lower(key);
        if (normalized == "hostport" || normalized == "host_port") {
            std::uint16_t reported = 0;
            if (!parse_port(value, reported) || reported != frontend_port)
                return {ResponseKind::metadata_mismatch, {}, "RULES hostport 与 frontend 不一致"};
        } else if (normalized == "ip" || normalized == "net_public_adr") {
            if (!address_matches(value, frontend_ip, frontend_port))
                return {ResponseKind::metadata_mismatch, {}, "RULES 公网地址与 frontend 不一致"};
        }
    }
    return cursor.done() ? ResponseResult{ResponseKind::valid, {}, {}}
                         : ResponseResult{ResponseKind::invalid, {}, "RULES 存在尾部数据"};
}

} // namespace

std::string query_type_name(QueryType type)
{
    switch (type) {
    case QueryType::info: return "info";
    case QueryType::player: return "player";
    case QueryType::rules: return "rules";
    }
    return "unknown";
}

std::vector<std::uint8_t> make_query(QueryType type,
                                     std::optional<std::uint32_t> challenge)
{
    std::vector<std::uint8_t> request;
    request.reserve(sizeof(header) + 1U + 25U + sizeof(std::uint32_t));
    for (const auto byte : header)
        request.push_back(byte);

    const auto append_u32_le = [&request](std::uint32_t value) {
        request.push_back(static_cast<std::uint8_t>(value));
        request.push_back(static_cast<std::uint8_t>(value >> 8U));
        request.push_back(static_cast<std::uint8_t>(value >> 16U));
        request.push_back(static_cast<std::uint8_t>(value >> 24U));
    };
    if (type == QueryType::info) {
        static constexpr char text[] = "Source Engine Query";
        request.push_back(0x54);
        for (const auto character : text)
            request.push_back(static_cast<std::uint8_t>(character));
        if (challenge)
            append_u32_le(*challenge);
    } else {
        request.push_back(type == QueryType::player ? 0x55 : 0x56);
        append_u32_le(challenge.value_or(0xffffffffU));
    }
    return request;
}

ResponseResult validate_response(QueryType type, std::span<const std::uint8_t> payload,
                                 const std::string &frontend_ip,
                                 std::uint16_t frontend_port)
{
    const std::uint8_t split_header[] = {0xfe, 0xff, 0xff, 0xff};
    if (starts_with(payload, split_header, sizeof(split_header)))
        return {ResponseKind::split, {}, "不缓存 split/compressed 响应"};
    if (!starts_with(payload, header, sizeof(header)) || payload.size() < 5)
        return {ResponseKind::invalid, {}, "响应缺少单包 A2S header"};
    if (payload[4] == 0x41) {
        if (payload.size() != 9)
            return {ResponseKind::invalid, {}, "challenge 响应长度错误"};
        std::uint32_t value = 0;
        std::memcpy(&value, payload.data() + 5, sizeof(value));
        return {ResponseKind::challenge, value, {}};
    }
    const std::uint8_t expected = type == QueryType::info ? 0x49 :
                                  type == QueryType::player ? 0x44 : 0x45;
    if (payload[4] != expected)
        return {ResponseKind::invalid, {}, "A2S 响应类型不匹配"};
    if (type == QueryType::info)
        return validate_info(payload, frontend_port);
    if (type == QueryType::player)
        return validate_player(payload);
    return validate_rules(payload, frontend_ip, frontend_port);
}

bool adjust_info_player_count(std::vector<std::uint8_t> &payload,
                              bool minimum_enabled, std::uint8_t minimum_players,
                              bool maximum_enabled, std::uint8_t maximum_players,
                              bool server_max_players_enabled,
                              std::uint8_t server_max_players,
                              std::span<const PlayerOffsetTier> tiers,
                              std::string &error)
{
    error.clear();
    if (payload.size() < 6 || !starts_with(payload, header, sizeof(header)) ||
        payload[4] != 0x49) {
        error = "不是可调整的 A2S_INFO 响应";
        return false;
    }
    std::size_t offset = 6;
    for (int field = 0; field < 4; ++field) {
        const auto begin = payload.begin() + static_cast<std::ptrdiff_t>(offset);
        const auto end = std::find(begin, payload.end(), 0);
        if (end == payload.end()) {
            error = "A2S_INFO 字符串越界";
            return false;
        }
        offset = static_cast<std::size_t>(end - payload.begin()) + 1;
    }
    if (payload.size() - offset < 4) {
        error = "A2S_INFO 玩家字段越界";
        return false;
    }
    offset += 2;
    const std::uint8_t players = payload[offset];
    const std::uint8_t maximum = server_max_players_enabled
        ? server_max_players : payload[offset + 1];
    const PlayerOffsetTier *selected = nullptr;
    for (const auto &tier : tiers) {
        if (players > tier.threshold && (!selected || tier.threshold > selected->threshold))
            selected = &tier;
    }
    unsigned adjusted = players;
    if (selected) {
        const int factor = 100 + selected->percent;
        adjusted = static_cast<unsigned>((static_cast<int>(players) * factor + 50) / 100);
    }
    if (minimum_enabled)
        adjusted = std::max<unsigned>(adjusted, minimum_players);
    if (maximum_enabled)
        adjusted = std::min<unsigned>(adjusted, maximum_players);
    payload[offset] = static_cast<std::uint8_t>(std::min<unsigned>(adjusted, maximum));
    if (server_max_players_enabled)
        payload[offset + 1] = server_max_players;
    return true;
}

} // namespace linux_filter::a2s
