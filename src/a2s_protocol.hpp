#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace linux_filter::a2s {

enum class QueryType : std::uint8_t {
    info = 1,
    player = 2,
    rules = 3,
};

enum class ResponseKind {
    valid,
    challenge,
    split,
    invalid,
    metadata_mismatch,
};

struct ResponseResult {
    ResponseKind kind{ResponseKind::invalid};
    std::optional<std::uint32_t> challenge;
    std::string detail;
};

struct PlayerOffsetTier {
    std::uint8_t threshold{0};
    std::int16_t percent{0};
};

std::string query_type_name(QueryType type);
std::vector<std::uint8_t> make_query(QueryType type,
                                     std::optional<std::uint32_t> challenge = std::nullopt);
ResponseResult validate_response(QueryType type, std::span<const std::uint8_t> payload,
                                 const std::string &frontend_ip,
                                 std::uint16_t frontend_port);
bool adjust_info_player_count(std::vector<std::uint8_t> &payload,
                              bool minimum_enabled, std::uint8_t minimum_players,
                              bool maximum_enabled, std::uint8_t maximum_players,
                              bool server_max_players_enabled,
                              std::uint8_t server_max_players,
                              std::span<const PlayerOffsetTier> tiers,
                              std::string &error);

} // namespace linux_filter::a2s
