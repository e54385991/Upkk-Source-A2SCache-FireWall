#include "a2s_protocol.hpp"

#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void expect(bool condition, const std::string &message)
{
    if (!condition)
        throw std::runtime_error(message);
}

void append_string(std::vector<std::uint8_t> &data, const std::string &value)
{
    data.insert(data.end(), value.begin(), value.end());
    data.push_back(0);
}

void append_u16(std::vector<std::uint8_t> &data, std::uint16_t value)
{
    data.push_back(static_cast<std::uint8_t>(value));
    data.push_back(static_cast<std::uint8_t>(value >> 8));
}

std::vector<std::uint8_t> info_response(std::uint16_t edf_port)
{
    std::vector<std::uint8_t> data = {0xff, 0xff, 0xff, 0xff, 0x49, 17};
    append_string(data, "server");
    append_string(data, "de_dust2");
    append_string(data, "csgo");
    append_string(data, "Counter-Strike 2");
    append_u16(data, 730);
    data.insert(data.end(), {1, 20, 0, 'd', 'l', 0, 1});
    append_string(data, "1.0");
    data.push_back(0x80);
    append_u16(data, edf_port);
    return data;
}

} // namespace

int main()
{
    using namespace linux_filter::a2s;

    const auto info = make_query(QueryType::info);
    expect(info.size() == 25 && info[4] == 0x54 && info.back() == 0,
           "INFO request format");
    const std::uint32_t token = 0x12345678;
    const auto challenged = make_query(QueryType::info, token);
    expect(challenged.size() == 29, "challenged INFO request format");
    std::uint32_t copied = 0;
    std::memcpy(&copied, challenged.data() + 25, sizeof(copied));
    expect(copied == token, "INFO challenge bytes");

    const std::vector<std::uint8_t> challenge = {
        0xff, 0xff, 0xff, 0xff, 0x41, 0x78, 0x56, 0x34, 0x12
    };
    const auto challenge_result = validate_response(QueryType::player, challenge,
                                                     "203.0.113.10", 27015);
    expect(challenge_result.kind == ResponseKind::challenge &&
           challenge_result.challenge == token, "challenge parsing");

    expect(validate_response(QueryType::info, info_response(27015),
                             "203.0.113.10", 27015).kind == ResponseKind::valid,
           "INFO response validates");
    expect(validate_response(QueryType::info, info_response(27016),
                             "203.0.113.10", 27015).kind == ResponseKind::metadata_mismatch,
           "INFO EDF mismatch rejected");

    auto adjusted_info = info_response(27015);
    std::string adjustment_error;
    const std::vector<PlayerOffsetTier> offsets = {{0, -50}, {10, 50}, {30, 20}};
    expect(adjust_info_player_count(adjusted_info, true, 8, false, 64, false, 64,
                                    offsets, adjustment_error),
           "INFO player adjustment succeeds");
    expect(adjusted_info[adjusted_info.size() - 14] == 8,
           "minimum player count applies after percentage and stays under max players");

    auto high_info = info_response(27015);
    high_info[high_info.size() - 14] = 40;
    expect(adjust_info_player_count(high_info, false, 0, false, 64, false, 64,
                                    offsets, adjustment_error),
           "highest player tier applies");
    expect(high_info[high_info.size() - 14] == 20,
           "adjusted players clamp to MaxPlayers");

    auto capped_info = info_response(27015);
    capped_info[capped_info.size() - 14] = 80;
    capped_info[capped_info.size() - 13] = 100;
    expect(adjust_info_player_count(capped_info, false, 0, true, 64, false, 64,
                                    offsets, adjustment_error),
           "configured player cap applies");
    expect(capped_info[capped_info.size() - 14] == 64,
           "adjusted players do not exceed configured maximum");

    auto server_max_info = info_response(27015);
    server_max_info[server_max_info.size() - 14] = 18;
    expect(adjust_info_player_count(server_max_info, false, 0, false, 64, true, 12,
                                    {}, adjustment_error),
           "server MaxPlayers adjustment succeeds");
    expect(server_max_info[server_max_info.size() - 14] == 12,
           "current players clamp to adjusted server MaxPlayers");
    expect(server_max_info[server_max_info.size() - 13] == 12,
           "A2S_INFO MaxPlayers field is rewritten");

    std::vector<std::uint8_t> player = {0xff, 0xff, 0xff, 0xff, 0x44, 1, 0};
    append_string(player, "alice");
    player.insert(player.end(), 8, 0);
    expect(validate_response(QueryType::player, player, "203.0.113.10", 27015).kind ==
           ResponseKind::valid, "PLAYER response validates");
    player.pop_back();
    expect(validate_response(QueryType::player, player, "203.0.113.10", 27015).kind ==
           ResponseKind::invalid, "truncated PLAYER rejected");

    std::vector<std::uint8_t> rules = {0xff, 0xff, 0xff, 0xff, 0x45, 2, 0};
    append_string(rules, "hostport");
    append_string(rules, "27015");
    append_string(rules, "net_public_adr");
    append_string(rules, "203.0.113.10:27015");
    expect(validate_response(QueryType::rules, rules, "203.0.113.10", 27015).kind ==
           ResponseKind::valid, "RULES metadata validates");
    expect(validate_response(QueryType::rules, rules, "203.0.113.11", 27015).kind ==
           ResponseKind::metadata_mismatch, "RULES address mismatch rejected");

    const std::vector<std::uint8_t> split = {0xfe, 0xff, 0xff, 0xff, 1, 2, 3};
    expect(validate_response(QueryType::info, split, "203.0.113.10", 27015).kind ==
           ResponseKind::split, "split response rejected");

    std::cout << "A2S protocol tests passed\n";
    return 0;
}
