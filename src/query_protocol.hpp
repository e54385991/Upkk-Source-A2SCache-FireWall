#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>

namespace linux_filter {

enum class QueryKind {
    INFO,
    PLAYER,
    RULES,
};

enum class ProbeMode {
    FORWARDER,
    BACKEND,
};

struct QueryParseResult {
    bool classified{false};
    QueryKind kind{QueryKind::INFO};
    bool cache_eligible{false};
    std::optional<std::uint32_t> challenge;
};

struct ResponseExpectations {
    std::optional<std::string> ip;
    std::optional<std::uint16_t> port;
};

struct ResponseValidationResult {
    bool valid{false};
    bool split{false};
    std::optional<std::uint16_t> advertised_port;
    std::string error;
};

QueryParseResult parse_query_request(std::span<const std::uint8_t> payload);
std::optional<std::uint32_t> parse_s2c_challenge(std::span<const std::uint8_t> payload);
ResponseValidationResult validate_query_response(
    QueryKind expected_kind,
    std::span<const std::uint8_t> payload,
    const ResponseExpectations &expectations = {});

} // namespace linux_filter
