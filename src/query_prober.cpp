#include "query_prober.hpp"

#include "filter_shared.h"

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <future>
#include <limits>
#include <random>
#include <utility>

namespace linux_filter {
namespace {

class Socket {
public:
    explicit Socket(int descriptor) : descriptor_(descriptor) {}
    ~Socket() { if (descriptor_ >= 0) close(descriptor_); }
    Socket(const Socket &) = delete;
    Socket &operator=(const Socket &) = delete;
    [[nodiscard]] int get() const { return descriptor_; }
private:
    int descriptor_{-1};
};

std::chrono::milliseconds jittered(std::uint32_t interval_ms)
{
    thread_local std::mt19937 generator(std::random_device{}());
    std::uniform_int_distribution<int> distribution(90, 110);
    return std::chrono::milliseconds(
        std::max<std::uint64_t>(1, static_cast<std::uint64_t>(interval_ms) *
                                  static_cast<unsigned>(distribution(generator)) / 100U));
}

std::chrono::milliseconds failure_delay(std::uint32_t interval_ms,
                                        std::uint32_t failures)
{
    const std::uint32_t shift = std::min<std::uint32_t>(failures, 5);
    const std::uint64_t delayed = static_cast<std::uint64_t>(interval_ms) << shift;
    return std::chrono::milliseconds(std::min<std::uint64_t>(delayed, 30000));
}

bool wait_readable(int descriptor, std::uint32_t timeout_ms, std::string &error)
{
    pollfd item {.fd = descriptor, .events = POLLIN, .revents = 0};
    int result;
    do {
        result = poll(&item, 1, static_cast<int>(timeout_ms));
    } while (result < 0 && errno == EINTR);
    if (result == 0) {
        error = "probe timeout";
        return false;
    }
    if (result < 0) {
        error = "poll: " + std::string(std::strerror(errno));
        return false;
    }
    if (!(item.revents & POLLIN)) {
        error = "probe socket error";
        return false;
    }
    return true;
}

bool send_query(int descriptor, const std::vector<std::uint8_t> &request,
                std::string &error)
{
    const ssize_t sent = send(descriptor, request.data(), request.size(), 0);
    if (sent != static_cast<ssize_t>(request.size())) {
        error = "send: " + std::string(std::strerror(errno));
        return false;
    }
    return true;
}

} // namespace

QueryProber::QueryProber(CacheWriter writer, CacheEraser eraser)
    : writer_(std::move(writer)), eraser_(std::move(eraser)),
      worker_(&QueryProber::worker_loop, this)
{
}

QueryProber::~QueryProber()
{
    stop();
}

void QueryProber::configure(const AppConfig &config)
{
    std::lock_guard lock(mutex_);
    epoch_++;
    generation_ = config.generation;
    timeout_ms_ = config.query_cache.probe_timeout_ms;
    max_concurrent_ = config.query_cache.max_concurrent_probes;
    enabled_ = config.enabled && config.query_cache.enabled &&
               config.query_cache.active_probe_enabled;
    tasks_.clear();
    const auto now = std::chrono::steady_clock::now();
    for (const auto &endpoint : config.query_cache.endpoints) {
        auto add = [&](a2s::QueryType type, bool selected,
                       std::uint32_t interval, std::uint32_t ttl) {
            if (selected) {
                Task task;
                task.endpoint = endpoint;
                task.type = type;
                task.next_due = now;
                task.interval_ms = interval;
                task.hard_ttl_ms = ttl;
                tasks_.push_back(std::move(task));
            }
        };
        add(a2s::QueryType::info, endpoint.cache_info,
            config.query_cache.info_interval_ms,
            config.query_cache.info_hard_ttl_ms);
        add(a2s::QueryType::player, endpoint.cache_player,
            config.query_cache.player_interval_ms,
            config.query_cache.player_hard_ttl_ms);
        add(a2s::QueryType::rules, endpoint.cache_rules,
            config.query_cache.rules_interval_ms,
            config.query_cache.rules_hard_ttl_ms);
    }
    refresh_requested_ = true;
    condition_.notify_all();
}

void QueryProber::refresh()
{
    std::lock_guard lock(mutex_);
    const auto now = std::chrono::steady_clock::now();
    for (auto &task : tasks_)
        task.next_due = now;
    refresh_requested_ = true;
    condition_.notify_all();
}

void QueryProber::reset_status()
{
    std::lock_guard lock(mutex_);
    for (auto &task : tasks_) {
        task.consecutive_failures = 0;
        task.probes = 0;
        task.successes = 0;
        task.last_success_unix_ms = 0;
        task.state = "pending";
        task.detail.clear();
    }
}

void QueryProber::stop()
{
    {
        std::lock_guard lock(mutex_);
        if (stopping_)
            return;
        stopping_ = true;
        condition_.notify_all();
    }
    if (worker_.joinable())
        worker_.join();
}

nlohmann::json QueryProber::status_json() const
{
    std::lock_guard lock(mutex_);
    nlohmann::json entries = nlohmann::json::array();
    for (const auto &task : tasks_) {
        entries.push_back({
            {"frontend_ip", task.endpoint.frontend_ip},
            {"frontend_port", task.endpoint.frontend_port},
            {"probe_mode", task.endpoint.probe_mode},
            {"probe_ip", task.endpoint.probe_ip},
            {"probe_port", task.endpoint.probe_port},
            {"type", a2s::query_type_name(task.type)},
            {"state", task.state},
            {"detail", task.detail},
            {"probes", task.probes},
            {"successes", task.successes},
            {"consecutive_failures", task.consecutive_failures},
            {"last_success_unix_ms", task.last_success_unix_ms},
        });
    }
    return {
        {"enabled", enabled_},
        {"generation", generation_},
        {"task_count", tasks_.size()},
        {"entries", std::move(entries)},
    };
}

std::string QueryProber::task_key(const QueryCacheEndpoint &endpoint,
                                  a2s::QueryType type)
{
    return endpoint.frontend_ip + ":" + std::to_string(endpoint.frontend_port) + "/" +
           a2s::query_type_name(type);
}

std::uint64_t QueryProber::monotonic_ns()
{
    timespec now {};
    clock_gettime(CLOCK_MONOTONIC, &now);
    return static_cast<std::uint64_t>(now.tv_sec) * 1000000000ULL +
           static_cast<std::uint64_t>(now.tv_nsec);
}

std::uint64_t QueryProber::unix_ms()
{
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}

QueryProber::ProbeResult QueryProber::probe_once(const WorkItem &work)
{
    in_addr address {};
    if (inet_pton(AF_INET, work.endpoint.probe_ip.c_str(), &address) != 1)
        return {false, true, {}, "invalid probe IPv4"};
    Socket socket(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    if (socket.get() < 0)
        return {false, false, {}, "socket: " + std::string(std::strerror(errno))};
    sockaddr_in peer {};
    peer.sin_family = AF_INET;
    peer.sin_addr = address;
    peer.sin_port = htons(work.endpoint.probe_port);
    if (connect(socket.get(), reinterpret_cast<const sockaddr *>(&peer), sizeof(peer)) != 0)
        return {false, false, {}, "connect: " + std::string(std::strerror(errno))};

    std::optional<std::uint32_t> challenge;
    for (int attempt = 0; attempt < 2; ++attempt) {
        std::string error;
        const auto request = a2s::make_query(work.type, challenge);
        if (!send_query(socket.get(), request, error) ||
            !wait_readable(socket.get(), work.timeout_ms, error))
            return {false, false, {}, std::move(error)};
        std::array<std::uint8_t, 2048> buffer {};
        const ssize_t received = recv(socket.get(), buffer.data(), buffer.size(), 0);
        if (received < 0)
            return {false, false, {}, "recv: " + std::string(std::strerror(errno))};
        const std::span<const std::uint8_t> response(buffer.data(),
                                                     static_cast<std::size_t>(received));
        const auto validation = a2s::validate_response(
            work.type, response, work.endpoint.frontend_ip, work.endpoint.frontend_port);
        if (validation.kind == a2s::ResponseKind::challenge && attempt == 0) {
            challenge = validation.challenge;
            continue;
        }
        if (validation.kind != a2s::ResponseKind::valid) {
            const bool invalidate = validation.kind == a2s::ResponseKind::split ||
                                    validation.kind == a2s::ResponseKind::invalid ||
                                    validation.kind == a2s::ResponseKind::metadata_mismatch;
            return {false, invalidate, {}, validation.detail.empty()
                ? "unexpected challenge" : validation.detail};
        }
        if (response.size() > FILTER_MAX_CACHE_PAYLOAD)
            return {false, true, {}, "response exceeds 1400-byte cache limit"};
        std::vector<std::uint8_t> payload(response.begin(), response.end());
        const auto &adjustment = work.endpoint.player_count_adjustment;
        if (work.type == a2s::QueryType::info &&
            (adjustment.enabled || adjustment.server_max_players_enabled)) {
            std::vector<a2s::PlayerOffsetTier> tiers;
            if (adjustment.enabled) {
                tiers.reserve(adjustment.tiers.size());
                for (const auto &tier : adjustment.tiers)
                    tiers.push_back({tier.threshold, tier.percent});
            }
            std::string adjustment_error;
            if (!a2s::adjust_info_player_count(payload,
                                               adjustment.enabled && adjustment.minimum_enabled,
                                               adjustment.minimum_players,
                                               adjustment.enabled && adjustment.maximum_enabled,
                                               adjustment.maximum_players,
                                               adjustment.server_max_players_enabled,
                                               adjustment.server_max_players, tiers,
                                               adjustment_error))
                return {false, true, {}, adjustment_error};
        }
        return {true, false, std::move(payload), {}};
    }
    return {false, true, {}, "challenge retry exhausted"};
}

void QueryProber::worker_loop()
{
    while (true) {
        std::vector<WorkItem> work;
        {
            std::unique_lock lock(mutex_);
            condition_.wait(lock, [&] { return stopping_ || enabled_; });
            if (stopping_)
                return;
            auto now = std::chrono::steady_clock::now();
            auto next_due = std::chrono::steady_clock::time_point::max();
            for (const auto &task : tasks_)
                next_due = std::min(next_due, task.next_due);
            if (!refresh_requested_ && next_due > now) {
                condition_.wait_until(lock, next_due, [&] {
                    return stopping_ || refresh_requested_ || !enabled_;
                });
                continue;
            }
            refresh_requested_ = false;
            now = std::chrono::steady_clock::now();
            for (auto &task : tasks_) {
                if (work.size() >= max_concurrent_ || task.next_due > now)
                    continue;
                work.push_back({task.endpoint, task.type, task.interval_ms,
                                task.hard_ttl_ms, timeout_ms_, generation_, epoch_,
                                task_key(task.endpoint, task.type)});
                task.next_due = now + jittered(task.interval_ms);
                task.state = "probing";
                task.probes++;
            }
            if (work.empty())
                continue;
        }

        std::vector<std::future<ProbeResult>> futures;
        futures.reserve(work.size());
        for (const auto &item : work)
            futures.push_back(std::async(std::launch::async, [item] { return probe_once(item); }));

        for (std::size_t index = 0; index < work.size(); ++index) {
            const WorkItem &item = work[index];
            ProbeResult result = futures[index].get();
            {
                std::lock_guard lock(mutex_);
                if (item.epoch != epoch_)
                    continue;
            }
            std::string map_error;
            if (result.success) {
                const std::uint64_t expiry = monotonic_ns() +
                    static_cast<std::uint64_t>(item.hard_ttl_ms) * 1000000ULL;
                if (!writer_(item.endpoint, item.type, result.payload, expiry,
                             item.generation, map_error)) {
                    result.success = false;
                    result.detail = "cache map: " + map_error;
                }
            } else if (result.invalidate) {
                if (!eraser_(item.endpoint, item.type, map_error) && result.detail.empty())
                    result.detail = "cache delete: " + map_error;
            }

            std::lock_guard lock(mutex_);
            if (item.epoch != epoch_)
                continue;
            const auto found = std::find_if(tasks_.begin(), tasks_.end(), [&](const Task &task) {
                return task_key(task.endpoint, task.type) == item.key;
            });
            if (found == tasks_.end())
                continue;
            const auto now = std::chrono::steady_clock::now();
            if (result.success) {
                found->successes++;
                found->consecutive_failures = 0;
                found->last_success_unix_ms = unix_ms();
                found->state = "healthy";
                found->detail.clear();
                found->next_due = now + jittered(found->interval_ms);
            } else {
                found->consecutive_failures++;
                found->state = result.invalidate ? "invalid" : "unreachable";
                found->detail = result.detail;
                found->next_due = now + failure_delay(found->interval_ms,
                                                       found->consecutive_failures);
            }
        }
    }
}

} // namespace linux_filter
