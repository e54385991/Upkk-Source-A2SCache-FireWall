#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "filter_shared.h"

namespace linux_filter {

inline constexpr const char *kGeoIpLatestUrl =
    "https://github.com/Loyalsoldier/geoip/releases/latest/download/Country.mmdb";

struct GeoIpDatabaseInfo {
    std::string database_type;
    std::uint16_t ip_version{0};
    std::uint64_t build_epoch{0};
    std::uint64_t file_size{0};
    std::string effective_url;
};

bool inspect_geoip_database(const std::filesystem::path &path,
                            GeoIpDatabaseInfo &info, std::string &error);
bool load_geoip_cidrs(const std::filesystem::path &path,
                      const std::vector<std::string> &countries,
                      std::vector<struct filter_cidr_key> &cidrs,
                      GeoIpDatabaseInfo &info, std::string &error);
bool download_latest_geoip_database(const std::filesystem::path &destination,
                                    GeoIpDatabaseInfo &info, std::string &error);

} // namespace linux_filter
