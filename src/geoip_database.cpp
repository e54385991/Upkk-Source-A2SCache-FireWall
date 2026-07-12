#include "geoip_database.hpp"

#include <arpa/inet.h>
#include <curl/curl.h>
#include <maxminddb.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <optional>
#include <unordered_set>

namespace linux_filter {
namespace {

constexpr std::uint64_t kMaximumDatabaseBytes = 128ULL * 1024ULL * 1024ULL;

struct MmdbHandle {
    MMDB_s value {};
    bool open{false};
    ~MmdbHandle() { if (open) MMDB_close(&value); }
};

bool open_database(const std::filesystem::path &path, MmdbHandle &handle,
                   GeoIpDatabaseInfo &info, std::string &error)
{
    const int status = MMDB_open(path.c_str(), MMDB_MODE_MMAP, &handle.value);
    if (status != MMDB_SUCCESS) {
        error = "无法打开 Country.mmdb: " + path.string() + ": " + MMDB_strerror(status);
        return false;
    }
    handle.open = true;
    if ((handle.value.metadata.ip_version != 4 && handle.value.metadata.ip_version != 6) ||
        handle.value.metadata.node_count == 0 || !handle.value.metadata.database_type) {
        error = "Country.mmdb 元数据无效: " + path.string();
        return false;
    }
    std::error_code size_error;
    info.file_size = std::filesystem::file_size(path, size_error);
    if (size_error) info.file_size = 0;
    info.database_type = handle.value.metadata.database_type;
    info.ip_version = handle.value.metadata.ip_version;
    info.build_epoch = handle.value.metadata.build_epoch;
    return true;
}

std::optional<std::string> read_country_code(MMDB_entry_s entry)
{
    const std::array<std::array<const char *, 3>, 4> paths {{
        {{"country", "iso_code", nullptr}},
        {{"registered_country", "iso_code", nullptr}},
        {{"country", nullptr, nullptr}},
        {{"iso_code", nullptr, nullptr}},
    }};
    for (const auto &path : paths) {
        MMDB_entry_data_s data {};
        const int status = path[1]
            ? MMDB_get_value(&entry, &data, path[0], path[1], nullptr)
            : MMDB_get_value(&entry, &data, path[0], nullptr);
        if (status == MMDB_SUCCESS && data.has_data &&
            data.type == MMDB_DATA_TYPE_UTF8_STRING && data.data_size == 2) {
            std::string code(data.utf8_string, data.data_size);
            std::transform(code.begin(), code.end(), code.begin(),
                           [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
            return code;
        }
    }
    return std::nullopt;
}

enum class Coverage { none, full, partial };

struct CollectResult {
    Coverage coverage{Coverage::none};
    std::vector<struct filter_cidr_key> cidrs;
};

bool selected_entry(MMDB_entry_s entry, const std::unordered_set<std::string> &selected)
{
    const auto code = read_country_code(entry);
    return code && selected.contains(*code);
}

bool collect_node(MMDB_s &mmdb, std::uint32_t node_number, std::uint32_t prefix,
                  std::uint8_t depth, const std::unordered_set<std::string> &selected,
                  CollectResult &result, std::string &error)
{
    if (depth >= 32) {
        error = "Country.mmdb IPv4 搜索树超过 32 位";
        return false;
    }
    MMDB_search_node_s node {};
    const int status = MMDB_read_node(&mmdb, node_number, &node);
    if (status != MMDB_SUCCESS) {
        error = "读取 Country.mmdb 搜索树失败: " + std::string(MMDB_strerror(status));
        return false;
    }

    auto collect_child = [&](bool right, std::uint64_t record, std::uint8_t record_type,
                             MMDB_entry_s entry, CollectResult &child) -> bool {
        const std::uint32_t child_prefix = right
            ? prefix | (1U << (31U - depth)) : prefix;
        if (record_type == MMDB_RECORD_TYPE_EMPTY) {
            child.coverage = Coverage::none;
            return true;
        }
        if (record_type == MMDB_RECORD_TYPE_DATA) {
            child.coverage = selected_entry(entry, selected) ? Coverage::full : Coverage::none;
            return true;
        }
        if (record_type == MMDB_RECORD_TYPE_SEARCH_NODE)
            return collect_node(mmdb, static_cast<std::uint32_t>(record), child_prefix,
                                static_cast<std::uint8_t>(depth + 1), selected, child, error);
        error = "Country.mmdb 包含无效搜索树记录";
        return false;
    };

    CollectResult left;
    CollectResult right;
    if (!collect_child(false, node.left_record, node.left_record_type,
                       node.left_record_entry, left) ||
        !collect_child(true, node.right_record, node.right_record_type,
                       node.right_record_entry, right))
        return false;
    if (left.coverage == Coverage::full && right.coverage == Coverage::full) {
        result.coverage = Coverage::full;
        return true;
    }
    result.coverage = (left.coverage == Coverage::none && right.coverage == Coverage::none)
        ? Coverage::none : Coverage::partial;
    result.cidrs.reserve(left.cidrs.size() + right.cidrs.size() + 2);
    result.cidrs.insert(result.cidrs.end(), left.cidrs.begin(), left.cidrs.end());
    result.cidrs.insert(result.cidrs.end(), right.cidrs.begin(), right.cidrs.end());
    const std::uint32_t child_length = static_cast<std::uint32_t>(depth + 1);
    if (left.coverage == Coverage::full)
        result.cidrs.push_back({child_length, htonl(prefix)});
    if (right.coverage == Coverage::full) {
        const std::uint32_t right_prefix = prefix | (1U << (31U - depth));
        result.cidrs.push_back({child_length, htonl(right_prefix)});
    }
    return true;
}

struct DownloadContext {
    std::FILE *file{nullptr};
    std::uint64_t bytes{0};
    bool too_large{false};
};

std::size_t write_download(void *data, std::size_t size, std::size_t count, void *opaque)
{
    auto *context = static_cast<DownloadContext *>(opaque);
    if (!context || !context->file || size == 0)
        return 0;
    const std::size_t bytes = size * count;
    if (count != 0 && bytes / count != size)
        return 0;
    if (context->bytes + bytes > kMaximumDatabaseBytes) {
        context->too_large = true;
        return 0;
    }
    const std::size_t written = std::fwrite(data, 1, bytes, context->file);
    context->bytes += written;
    return written;
}

} // namespace

bool inspect_geoip_database(const std::filesystem::path &path,
                            GeoIpDatabaseInfo &info, std::string &error)
{
    error.clear();
    info = {};
    MmdbHandle handle;
    return open_database(path, handle, info, error);
}

bool load_geoip_cidrs(const std::filesystem::path &path,
                      const std::vector<std::string> &countries,
                      std::vector<struct filter_cidr_key> &cidrs,
                      GeoIpDatabaseInfo &info, std::string &error)
{
    error.clear();
    cidrs.clear();
    info = {};
    MmdbHandle handle;
    if (!open_database(path, handle, info, error))
        return false;
    std::unordered_set<std::string> selected(countries.begin(), countries.end());
    const std::uint32_t start_node = handle.value.metadata.ip_version == 6
        ? handle.value.ipv4_start_node.node_value : 0;
    if (start_node >= handle.value.metadata.node_count) {
        error = "Country.mmdb 不包含可展开的 IPv4 搜索树";
        return false;
    }
    CollectResult result;
    if (!collect_node(handle.value, start_node, 0, 0, selected, result, error))
        return false;
    cidrs = std::move(result.cidrs);
    if (result.coverage == Coverage::full)
        cidrs.push_back({0, 0});
    if (cidrs.empty()) {
        error = "Country.mmdb 中没有所选国家的 IPv4 网段";
        return false;
    }
    return true;
}

bool download_latest_geoip_database(const std::filesystem::path &destination,
                                    GeoIpDatabaseInfo &info, std::string &error)
{
    error.clear();
    info = {};
    std::error_code filesystem_error;
    std::filesystem::create_directories(destination.parent_path(), filesystem_error);
    if (filesystem_error) {
        error = "无法创建 GeoIP2 数据目录: " + filesystem_error.message();
        return false;
    }
    const auto temporary = destination.string() + ".download-" + std::to_string(getpid());
    std::FILE *file = std::fopen(temporary.c_str(), "wb");
    if (!file) {
        error = "无法创建 GeoIP2 临时文件: " + std::string(std::strerror(errno));
        return false;
    }
    DownloadContext context {.file = file};
    static std::once_flag curl_once;
    std::call_once(curl_once, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });
    CURL *curl = curl_easy_init();
    if (!curl) {
        std::fclose(file);
        std::filesystem::remove(temporary, filesystem_error);
        error = "初始化 HTTPS 下载器失败";
        return false;
    }
    curl_easy_setopt(curl, CURLOPT_URL, kGeoIpLatestUrl);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 8L);
    curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 15L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 180L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "linux-filterd/0.1 GeoIP2 updater");
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_download);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &context);
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "https");
#else
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTPS);
#endif
    const CURLcode result = curl_easy_perform(curl);
    long response_code = 0;
    char *effective_url = nullptr;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response_code);
    curl_easy_getinfo(curl, CURLINFO_EFFECTIVE_URL, &effective_url);
    if (effective_url) info.effective_url = effective_url;
    curl_easy_cleanup(curl);
    const bool flushed = std::fflush(file) == 0 && fsync(fileno(file)) == 0;
    const bool closed = std::fclose(file) == 0;
    if (result != CURLE_OK || response_code != 200 || context.too_large || !flushed || !closed) {
        std::filesystem::remove(temporary, filesystem_error);
        error = context.too_large ? "Country.mmdb 超过 128 MiB 安全上限" :
            result != CURLE_OK ? "下载 Country.mmdb 失败: " + std::string(curl_easy_strerror(result)) :
            response_code != 200 ? "下载 Country.mmdb 返回 HTTP " + std::to_string(response_code) :
            "写入 Country.mmdb 临时文件失败";
        return false;
    }
    GeoIpDatabaseInfo downloaded;
    if (!inspect_geoip_database(temporary, downloaded, error)) {
        std::filesystem::remove(temporary, filesystem_error);
        return false;
    }
    downloaded.effective_url = info.effective_url;
    if (chmod(temporary.c_str(), 0640) != 0) {
        std::filesystem::remove(temporary, filesystem_error);
        error = "设置 Country.mmdb 权限失败: " + std::string(std::strerror(errno));
        return false;
    }
    std::filesystem::rename(temporary, destination, filesystem_error);
    if (filesystem_error) {
        std::filesystem::remove(temporary, filesystem_error);
        error = "原子替换 Country.mmdb 失败: " + filesystem_error.message();
        return false;
    }
    info = std::move(downloaded);
    return true;
}

} // namespace linux_filter
