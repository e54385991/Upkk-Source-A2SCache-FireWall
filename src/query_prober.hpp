#pragma once

#include "a2s_protocol.hpp"
#include "config.hpp"

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

namespace linux_filter {

class QueryProber {
public:
    using CacheWriter = std::function<bool(
        const QueryCacheEndpoint &, a2s::QueryType,
        const std::vector<std::uint8_t> &, std::uint64_t,
        std::uint32_t, std::string &)>;
    using CacheEraser = std::function<bool(
        const QueryCacheEndpoint &, a2s::QueryType, std::string &)>;

    QueryProber(CacheWriter writer, CacheEraser eraser);
    ~QueryProber();

    QueryProber(const QueryProber &) = delete;
    QueryProber &operator=(const QueryProber &) = delete;

    void configure(const AppConfig &config);
    void refresh();
    void reset_status();
    void stop();
    [[nodiscard]] nlohmann::json status_json() const;

private:
    struct Task {
        QueryCacheEndpoint endpoint;
        a2s::QueryType type{a2s::QueryType::info};
        std::chrono::steady_clock::time_point next_due{};
        std::uint32_t interval_ms{1000};
        std::uint32_t hard_ttl_ms{5000};
        std::uint32_t consecutive_failures{0};
        std::uint64_t probes{0};
        std::uint64_t successes{0};
        std::uint64_t last_success_unix_ms{0};
        std::string state{"pending"};
        std::string detail;
    };

    struct WorkItem {
        QueryCacheEndpoint endpoint;
        a2s::QueryType type{a2s::QueryType::info};
        std::uint32_t interval_ms{1000};
        std::uint32_t hard_ttl_ms{5000};
        std::uint32_t timeout_ms{500};
        std::uint32_t generation{0};
        std::uint64_t epoch{0};
        std::string key;
    };

    struct ProbeResult {
        bool success{false};
        bool invalidate{false};
        std::vector<std::uint8_t> payload;
        std::string detail;
    };

    void worker_loop();
    static ProbeResult probe_once(const WorkItem &work);
    static std::string task_key(const QueryCacheEndpoint &endpoint, a2s::QueryType type);
    static std::uint64_t monotonic_ns();
    static std::uint64_t unix_ms();

    CacheWriter writer_;
    CacheEraser eraser_;
    mutable std::mutex mutex_;
    std::condition_variable condition_;
    std::thread worker_;
    std::vector<Task> tasks_;
    std::uint32_t timeout_ms_{500};
    std::uint32_t max_concurrent_{64};
    std::uint32_t generation_{0};
    std::uint64_t epoch_{0};
    bool enabled_{false};
    bool stopping_{false};
    bool refresh_requested_{false};
};

} // namespace linux_filter
