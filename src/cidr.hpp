#pragma once

#include <optional>
#include <string>

#include "filter_shared.h"

namespace linux_filter {

struct ParsedCidr {
    struct filter_cidr_key key {};
    std::string canonical;
};

std::optional<ParsedCidr> parse_ipv4_cidr(const std::string &text, std::string &error);

} // namespace linux_filter
