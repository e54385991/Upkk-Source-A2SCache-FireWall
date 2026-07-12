#include "cidr.hpp"

#include <arpa/inet.h>

#include <charconv>
#include <cstdint>

namespace linux_filter {

std::optional<ParsedCidr> parse_ipv4_cidr(const std::string &text, std::string &error)
{
    const auto slash = text.find('/');
    const std::string address_text = text.substr(0, slash);
    unsigned int prefix = 32;
    struct in_addr address {};

    if (address_text.empty() || inet_pton(AF_INET, address_text.c_str(), &address) != 1) {
        error = "无效的 IPv4 地址: " + text;
        return std::nullopt;
    }

    if (slash != std::string::npos) {
        const std::string prefix_text = text.substr(slash + 1);
        const char *begin = prefix_text.data();
        const char *end = begin + prefix_text.size();
        auto [ptr, ec] = std::from_chars(begin, end, prefix);
        if (prefix_text.empty() || ec != std::errc{} || ptr != end || prefix > 32) {
            error = "无效的 CIDR 前缀: " + text;
            return std::nullopt;
        }
    }

    std::uint32_t host_address = ntohl(address.s_addr);
    const std::uint32_t mask = prefix == 0 ? 0U : (0xffffffffU << (32U - prefix));
    host_address &= mask;
    address.s_addr = htonl(host_address);

    char canonical_address[INET_ADDRSTRLEN] = {};
    if (inet_ntop(AF_INET, &address, canonical_address, sizeof(canonical_address)) == nullptr) {
        error = "无法规范化 CIDR: " + text;
        return std::nullopt;
    }

    ParsedCidr result;
    result.key.prefix_len = prefix;
    result.key.addr = address.s_addr;
    result.canonical = std::string(canonical_address) + "/" + std::to_string(prefix);
    return result;
}

} // namespace linux_filter
