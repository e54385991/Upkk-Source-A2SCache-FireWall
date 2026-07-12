#include "query_prober.hpp"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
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

std::vector<std::uint8_t> info_response()
{
    std::vector<std::uint8_t> data = {0xff, 0xff, 0xff, 0xff, 0x49, 17};
    append_string(data, "mock");
    append_string(data, "de_test");
    append_string(data, "csgo");
    append_string(data, "Counter-Strike 2");
    data.push_back(0xda);
    data.push_back(0x02);
    data.insert(data.end(), {1, 20, 0, 'd', 'l', 0, 1});
    append_string(data, "1.0");
    return data;
}

class MockServer {
public:
    MockServer()
    {
        descriptor_ = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        expect(descriptor_ >= 0, "mock socket");
        timeval timeout {.tv_sec = 0, .tv_usec = 200000};
        setsockopt(descriptor_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = 0;
        expect(bind(descriptor_, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) == 0,
               "mock bind");
        socklen_t length = sizeof(address);
        expect(getsockname(descriptor_, reinterpret_cast<sockaddr *>(&address), &length) == 0,
               "mock getsockname");
        port_ = ntohs(address.sin_port);
        thread_ = std::thread(&MockServer::run, this);
    }

    ~MockServer()
    {
        stopping_ = true;
        if (thread_.joinable())
            thread_.join();
        close(descriptor_);
    }

    [[nodiscard]] std::uint16_t port() const { return port_; }

private:
    void run()
    {
        while (!stopping_) {
            std::array<std::uint8_t, 256> buffer {};
            sockaddr_in peer {};
            socklen_t length = sizeof(peer);
            const ssize_t received = recvfrom(descriptor_, buffer.data(), buffer.size(), 0,
                                              reinterpret_cast<sockaddr *>(&peer), &length);
            if (received < 5)
                continue;
            std::vector<std::uint8_t> response;
            if (buffer[4] == 0x54) {
                response = info_response();
            } else if (buffer[4] == 0x55 || buffer[4] == 0x56) {
                std::uint32_t challenge = 0;
                if (received >= 9)
                    std::memcpy(&challenge, buffer.data() + 5, sizeof(challenge));
                if (challenge == 0xffffffffU) {
                    response = {0xff, 0xff, 0xff, 0xff, 0x41, 0x78, 0x56, 0x34, 0x12};
                } else if (buffer[4] == 0x55) {
                    response = {0xff, 0xff, 0xff, 0xff, 0x44, 0};
                } else {
                    response = {0xff, 0xff, 0xff, 0xff, 0x45, 0, 0};
                }
            }
            if (!response.empty())
                sendto(descriptor_, response.data(), response.size(), 0,
                       reinterpret_cast<const sockaddr *>(&peer), length);
        }
    }

    int descriptor_{-1};
    std::uint16_t port_{0};
    std::atomic<bool> stopping_{false};
    std::thread thread_;
};

} // namespace

int main()
{
    using namespace linux_filter;
    MockServer server;
    std::mutex mutex;
    std::condition_variable condition;
    std::set<a2s::QueryType> written;
    std::vector<std::uint8_t> info_payload;

    QueryProber prober(
        [&](const QueryCacheEndpoint &, a2s::QueryType type,
            const std::vector<std::uint8_t> &payload, std::uint64_t expiry,
            std::uint32_t generation, std::string &) {
            expect(!payload.empty(), "probe payload");
            expect(expiry > 0 && generation == 9, "cache metadata");
            {
                std::lock_guard lock(mutex);
                written.insert(type);
                if (type == a2s::QueryType::info)
                    info_payload = payload;
            }
            condition.notify_all();
            return true;
        },
        [](const QueryCacheEndpoint &, a2s::QueryType, std::string &) { return true; });

    AppConfig config;
    config.generation = 9;
    config.enabled = true;
    config.port_min = 27015;
    config.port_max = 27015;
    config.query_cache.enabled = true;
    config.query_cache.active_probe_enabled = true;
    config.query_cache.probe_timeout_ms = 500;
    config.query_cache.info_interval_ms = 10000;
    config.query_cache.player_interval_ms = 10000;
    config.query_cache.rules_interval_ms = 10000;
    config.query_cache.endpoints.push_back({
        "203.0.113.10", 27015, "backend", "127.0.0.1", server.port(),
        true, true, true
    });
    config.query_cache.endpoints.front().player_count_adjustment.server_max_players_enabled = true;
    config.query_cache.endpoints.front().player_count_adjustment.server_max_players = 12;
    prober.configure(config);

    {
        std::unique_lock lock(mutex);
        expect(condition.wait_for(lock, std::chrono::seconds(3), [&] {
            return written.size() == 3;
        }), "all query types should be actively probed");
        expect(info_payload.size() >= 11 && info_payload[info_payload.size() - 10] == 12,
               "server MaxPlayers applies without enabling player-count offsets");
    }
    const auto status = prober.status_json();
    expect(status.at("enabled").get<bool>(), "prober enabled status");
    expect(status.at("task_count").get<std::size_t>() == 3, "three probe tasks");
    for (const auto &entry : status.at("entries"))
        expect(entry.at("state") == "healthy", "probe health status");
    prober.stop();
    std::cout << "query prober tests passed\n";
    return 0;
}
