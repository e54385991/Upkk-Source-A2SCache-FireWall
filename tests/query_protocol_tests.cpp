#include "query_protocol.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using Bytes = std::vector<std::uint8_t>;
using linux_filter::ProbeMode;
using linux_filter::QueryKind;
using linux_filter::ResponseExpectations;

void expect(bool condition, const std::string &message)
{
    if (!condition)
        throw std::runtime_error(message);
}

void append_u16(Bytes &bytes, std::uint16_t value)
{
    bytes.push_back(static_cast<std::uint8_t>(value));
    bytes.push_back(static_cast<std::uint8_t>(value >> 8U));
}

void append_u32(Bytes &bytes, std::uint32_t value)
{
    for (unsigned shift = 0; shift < 32; shift += 8)
        bytes.push_back(static_cast<std::uint8_t>(value >> shift));
}

void append_u64(Bytes &bytes, std::uint64_t value)
{
    for (unsigned shift = 0; shift < 64; shift += 8)
        bytes.push_back(static_cast<std::uint8_t>(value >> shift));
}

void append_cstring(Bytes &bytes, std::string_view value)
{
    bytes.insert(bytes.end(), value.begin(), value.end());
    bytes.push_back(0);
}

Bytes connectionless(std::uint8_t type)
{
    return {0xff, 0xff, 0xff, 0xff, type};
}

Bytes info_request()
{
    Bytes bytes = connectionless(0x54);
    append_cstring(bytes, "Source Engine Query");
    return bytes;
}

Bytes challenged_request(std::uint8_t type, std::uint32_t challenge)
{
    Bytes bytes = connectionless(type);
    append_u32(bytes, challenge);
    return bytes;
}

Bytes valid_info_response(bool include_edf_port = false)
{
    Bytes bytes = connectionless(0x49);
    bytes.push_back(17);
    append_cstring(bytes, "A server");
    append_cstring(bytes, "de_dust2");
    append_cstring(bytes, "csgo");
    append_cstring(bytes, "Counter-Strike");
    append_u16(bytes, 730);
    bytes.push_back(12);
    bytes.push_back(24);
    bytes.push_back(1);
    bytes.push_back('d');
    bytes.push_back('l');
    bytes.push_back(0);
    bytes.push_back(1);
    append_cstring(bytes, "1.0.0.0");
    if (include_edf_port) {
        bytes.push_back(0xf1);
        append_u16(bytes, 27016);
        append_u64(bytes, UINT64_C(0x1122334455667788));
        append_u16(bytes, 27020);
        append_cstring(bytes, "SourceTV");
        append_cstring(bytes, "secure,linux");
        append_u64(bytes, UINT64_C(0x8877665544332211));
    }
    return bytes;
}

Bytes valid_player_response()
{
    Bytes bytes = connectionless(0x44);
    bytes.push_back(2);
    bytes.push_back(0);
    append_cstring(bytes, "Alice");
    append_u32(bytes, 15);
    append_u32(bytes, UINT32_C(0x3fc00000));
    bytes.push_back(1);
    append_cstring(bytes, "Bob");
    append_u32(bytes, UINT32_C(0xfffffff9));
    append_u32(bytes, UINT32_C(0x41200000));
    return bytes;
}

Bytes valid_rules_response()
{
    Bytes bytes = connectionless(0x45);
    append_u16(bytes, 4);
    append_cstring(bytes, "hostname");
    append_cstring(bytes, "A server");
    append_cstring(bytes, "hostport");
    append_cstring(bytes, "27015");
    append_cstring(bytes, "ip");
    append_cstring(bytes, "203.0.113.7:27015");
    append_cstring(bytes, "net_public_adr");
    append_cstring(bytes, "203.0.113.7:27015");
    return bytes;
}

void test_request_classification()
{
    const auto info = info_request();
    auto parsed = linux_filter::parse_query_request(info);
    expect(parsed.classified, "standard INFO should be classified");
    expect(parsed.kind == QueryKind::INFO, "INFO kind should be returned");
    expect(parsed.cache_eligible, "base INFO should be cache eligible");
    expect(!parsed.challenge.has_value(), "base INFO should not have a challenge");

    auto challenged_info = info;
    append_u32(challenged_info, UINT32_C(0x89abcdef));
    parsed = linux_filter::parse_query_request(challenged_info);
    expect(parsed.classified && parsed.cache_eligible, "challenged INFO should be eligible");
    expect(parsed.challenge == UINT32_C(0x89abcdef), "INFO challenge should be little endian");

    auto future_info = info;
    future_info.push_back(0x01);
    parsed = linux_filter::parse_query_request(future_info);
    expect(parsed.classified, "INFO with future data should remain classified");
    expect(!parsed.cache_eligible, "INFO with non-challenge data must not be cached");

    for (const auto kind : {QueryKind::PLAYER, QueryKind::RULES}) {
        const auto type = kind == QueryKind::PLAYER ? 0x55 : 0x56;
        auto request = challenged_request(type, UINT32_C(0xffffffff));
        parsed = linux_filter::parse_query_request(request);
        expect(parsed.classified && parsed.kind == kind, "challenged request should classify");
        expect(parsed.cache_eligible, "exact PLAYER/RULES request should be eligible");
        expect(parsed.challenge == UINT32_C(0xffffffff), "any challenge token should parse");

        request.push_back(0x99);
        parsed = linux_filter::parse_query_request(request);
        expect(parsed.classified, "request with future data should remain classified");
        expect(!parsed.cache_eligible, "request with future data must not be cached");
    }

    auto truncated_info = info;
    truncated_info.pop_back();
    expect(!linux_filter::parse_query_request(truncated_info).classified,
           "unterminated INFO signature must not classify");
    expect(!linux_filter::parse_query_request({info.data(), 4}).classified,
           "truncated connectionless header must not classify");

    const auto truncated_player = connectionless(0x55);
    expect(!linux_filter::parse_query_request(truncated_player).classified,
           "PLAYER without challenge must not classify");
}

void test_challenge_response()
{
    auto response = connectionless(0x41);
    append_u32(response, UINT32_C(0x78563412));
    expect(linux_filter::parse_s2c_challenge(response) == UINT32_C(0x78563412),
           "S2C_CHALLENGE token should parse");
    response.push_back(0);
    expect(!linux_filter::parse_s2c_challenge(response),
           "S2C_CHALLENGE with trailing bytes should be rejected");
    response.resize(8);
    expect(!linux_filter::parse_s2c_challenge(response),
           "truncated S2C_CHALLENGE should be rejected");
}

void test_info_response()
{
    auto response = valid_info_response();
    auto result = linux_filter::validate_query_response(QueryKind::INFO, response);
    expect(result.valid && !result.split, "well-formed INFO response should validate");
    expect(!result.advertised_port, "INFO without EDF should not advertise a port");

    response = valid_info_response(true);
    result = linux_filter::validate_query_response(
        QueryKind::INFO, response, ResponseExpectations{"203.0.113.7", 27016});
    expect(result.valid, "INFO with all defined EDF fields should validate");
    expect(result.advertised_port == 27016, "INFO EDF port should be returned");

    result = linux_filter::validate_query_response(
        QueryKind::INFO, response, ResponseExpectations{"203.0.113.7", 27015});
    expect(!result.valid, "INFO EDF port differing from frontend port must be rejected");

    result = linux_filter::validate_query_response(
        QueryKind::INFO, valid_info_response(), ResponseExpectations{"203.0.113.7", 27015});
    expect(result.valid, "INFO without an EDF port should not fail port compatibility");

    auto unterminated = valid_info_response();
    unterminated.pop_back();
    result = linux_filter::validate_query_response(QueryKind::INFO, unterminated);
    expect(!result.valid, "unterminated INFO version must be rejected");

    auto truncated_edf = valid_info_response();
    truncated_edf.push_back(0x80);
    truncated_edf.push_back(0x87);
    result = linux_filter::validate_query_response(QueryKind::INFO, truncated_edf);
    expect(!result.valid, "truncated INFO EDF port must be rejected");

    auto unknown_edf = valid_info_response();
    unknown_edf.push_back(0x02);
    result = linux_filter::validate_query_response(QueryKind::INFO, unknown_edf);
    expect(!result.valid, "unknown INFO EDF bits must be rejected");

    auto trailing = valid_info_response();
    trailing.push_back(0);
    trailing.push_back(0);
    result = linux_filter::validate_query_response(QueryKind::INFO, trailing);
    expect(!result.valid, "trailing INFO bytes must be rejected");
}

void test_player_response()
{
    auto response = valid_player_response();
    auto result = linux_filter::validate_query_response(QueryKind::PLAYER, response);
    expect(result.valid, "well-formed PLAYER response should validate");

    response[5] = 3;
    result = linux_filter::validate_query_response(QueryKind::PLAYER, response);
    expect(!result.valid, "PLAYER count larger than payload must be rejected");

    response = valid_player_response();
    response.pop_back();
    result = linux_filter::validate_query_response(QueryKind::PLAYER, response);
    expect(!result.valid, "truncated PLAYER entry must be rejected");

    response = valid_player_response();
    response.push_back(0);
    result = linux_filter::validate_query_response(QueryKind::PLAYER, response);
    expect(!result.valid, "trailing PLAYER bytes must be rejected");
}

void test_rules_response()
{
    auto response = valid_rules_response();
    const ResponseExpectations expected{"203.0.113.7", 27015};
    auto result = linux_filter::validate_query_response(QueryKind::RULES, response, expected);
    expect(result.valid, "compatible RULES metadata should validate");

    auto mismatch = response;
    const std::string old_address = "203.0.113.7:27015";
    const std::string new_address = "198.51.10.4:27015";
    const auto found = std::search(mismatch.begin(), mismatch.end(), old_address.begin(), old_address.end());
    expect(found != mismatch.end(), "RULES fixture address should be found");
    std::copy(new_address.begin(), new_address.end(), found);
    result = linux_filter::validate_query_response(QueryKind::RULES, mismatch, expected);
    expect(!result.valid, "RULES IP metadata mismatch must be rejected");

    result = linux_filter::validate_query_response(
        QueryKind::RULES, response, ResponseExpectations{"203.0.113.7", 27016});
    expect(!result.valid, "RULES hostport mismatch must be rejected");

    response = valid_rules_response();
    response[5] = 5;
    result = linux_filter::validate_query_response(QueryKind::RULES, response, expected);
    expect(!result.valid, "RULES count larger than payload must be rejected");

    response = valid_rules_response();
    response.pop_back();
    result = linux_filter::validate_query_response(QueryKind::RULES, response, expected);
    expect(!result.valid, "unterminated RULES value must be rejected");
}

void test_response_type_and_split()
{
    auto result = linux_filter::validate_query_response(QueryKind::PLAYER, valid_info_response());
    expect(!result.valid, "response kind mismatch must be rejected");

    const Bytes split = {0xfe, 0xff, 0xff, 0xff, 0x01, 0x02, 0x03, 0x04};
    result = linux_filter::validate_query_response(QueryKind::INFO, split);
    expect(!result.valid && result.split, "split packet must be identified separately");

    const Bytes reversed_split = {0xff, 0xff, 0xff, 0xfe, 0x01, 0x02, 0x03, 0x04};
    result = linux_filter::validate_query_response(QueryKind::INFO, reversed_split);
    expect(!result.valid && !result.split, "only FE FF FF FF is a split packet header");

    const Bytes truncated = {0xff, 0xff, 0xff};
    result = linux_filter::validate_query_response(QueryKind::INFO, truncated);
    expect(!result.valid && !result.split, "truncated response header must be rejected");
}

} // namespace

int main()
{
    expect(ProbeMode::FORWARDER != ProbeMode::BACKEND, "probe modes should be distinct");
    test_request_classification();
    test_challenge_response();
    test_info_response();
    test_player_response();
    test_rules_response();
    test_response_type_and_split();
    std::cout << "query protocol tests passed\n";
    return 0;
}
