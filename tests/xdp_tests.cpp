#include "filter_shared.h"

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

#ifndef FILTER_TEST_BPF_OBJECT
#error FILTER_TEST_BPF_OBJECT is required
#endif

namespace {

struct TestBanEntry {
    std::uint32_t lock;
    std::uint32_t reasons;
    std::uint64_t until_ns;
};

void expect(bool condition, const std::string &message)
{
    if (!condition)
        throw std::runtime_error(message);
}

std::uint16_t checksum(const std::uint8_t *data, std::size_t length, std::uint32_t initial = 0)
{
    std::uint32_t sum = initial;
    for (std::size_t index = 0; index + 1 < length; index += 2)
        sum += (static_cast<std::uint16_t>(data[index]) << 8) | data[index + 1];
    if (length & 1U)
        sum += static_cast<std::uint16_t>(data[length - 1]) << 8;
    while (sum >> 16)
        sum = (sum & 0xffffU) + (sum >> 16);
    return static_cast<std::uint16_t>(~sum);
}

std::vector<std::uint8_t> packet(const char *source_ip, const char *destination_ip,
                                 std::uint16_t destination_port,
                                 const std::vector<std::uint8_t> &payload,
                                 std::uint16_t declared_udp_length = 0)
{
    std::vector<std::uint8_t> frame(sizeof(ethhdr) + sizeof(iphdr) + sizeof(udphdr) + payload.size());
    auto *eth = reinterpret_cast<ethhdr *>(frame.data());
    const std::uint8_t source_mac[ETH_ALEN] = {0x02, 0, 0, 0, 0, 1};
    const std::uint8_t destination_mac[ETH_ALEN] = {0x02, 0, 0, 0, 0, 2};
    std::memcpy(eth->h_source, source_mac, ETH_ALEN);
    std::memcpy(eth->h_dest, destination_mac, ETH_ALEN);
    eth->h_proto = htons(ETH_P_IP);

    auto *ip = reinterpret_cast<iphdr *>(frame.data() + sizeof(*eth));
    ip->version = 4;
    ip->ihl = 5;
    ip->ttl = 64;
    ip->protocol = IPPROTO_UDP;
    ip->tot_len = htons(static_cast<std::uint16_t>(sizeof(*ip) + sizeof(udphdr) + payload.size()));
    expect(inet_pton(AF_INET, source_ip, &ip->saddr) == 1, "source address");
    expect(inet_pton(AF_INET, destination_ip, &ip->daddr) == 1, "destination address");
    ip->check = htons(checksum(reinterpret_cast<const std::uint8_t *>(ip), sizeof(*ip)));

    auto *udp = reinterpret_cast<udphdr *>(reinterpret_cast<std::uint8_t *>(ip) + sizeof(*ip));
    udp->source = htons(40000);
    udp->dest = htons(destination_port);
    udp->len = htons(declared_udp_length ? declared_udp_length :
                     static_cast<std::uint16_t>(sizeof(*udp) + payload.size()));
    std::memcpy(udp + 1, payload.data(), payload.size());
    return frame;
}

std::uint32_t run(int program_fd, const std::vector<std::uint8_t> &input,
                  std::vector<std::uint8_t> &output)
{
    output.resize(2048);
    LIBBPF_OPTS(bpf_test_run_opts, options,
        .data_in = input.data(),
        .data_out = output.data(),
        .data_size_in = static_cast<std::uint32_t>(input.size()),
        .data_size_out = static_cast<std::uint32_t>(output.size()),
        .repeat = 1,
    );
    if (bpf_prog_test_run_opts(program_fd, &options) != 0)
        throw std::runtime_error("bpf_prog_test_run_opts: " + std::string(std::strerror(errno)));
    output.resize(options.data_size_out);
    return options.retval;
}

void update_config(int fd, const filter_config &config)
{
    const std::uint32_t zero = 0;
    if (bpf_map_update_elem(fd, &zero, &config, BPF_ANY) != 0)
        throw std::runtime_error("update config map");
}

std::uint64_t read_stat(int fd, filter_stat_id id)
{
    const int cpu_count = libbpf_num_possible_cpus();
    expect(cpu_count > 0, "possible CPU count");
    const std::uint32_t zero = 0;
    std::vector<filter_stats> values(static_cast<std::size_t>(cpu_count));
    expect(bpf_map_lookup_elem(fd, &zero, values.data()) == 0, "stats map lookup");
    std::uint64_t total = 0;
    for (const auto &value : values) total += value.values[id];
    return total;
}

} // namespace

int main()
{
    bpf_object *object = bpf_object__open_file(FILTER_TEST_BPF_OBJECT, nullptr);
    const long open_error = libbpf_get_error(object);
    if (open_error)
        throw std::runtime_error("open BPF object: " + std::to_string(open_error));
    if (const int error = bpf_object__load(object); error != 0) {
        bpf_object__close(object);
        if (error == -EPERM || error == -EACCES)
            return 77;
        throw std::runtime_error("load BPF object: " + std::to_string(error));
    }

    try {
        bpf_program *program = bpf_object__find_program_by_name(object, "filter_entry");
        bpf_program *core_program = bpf_object__find_program_by_name(object, "filter_xdp");
        bpf_program *post_program = bpf_object__find_program_by_name(object, "filter_post");
        bpf_program *cache_program = bpf_object__find_program_by_name(object, "filter_cache");
        expect(program != nullptr && core_program != nullptr && post_program != nullptr &&
               cache_program != nullptr, "XDP entry/core/post/cache programs");
        const int program_fd = bpf_program__fd(program);
        const int core_program_fd = bpf_program__fd(core_program);
        const int post_program_fd = bpf_program__fd(post_program);
        const int cache_program_fd = bpf_program__fd(cache_program);
        const int config_fd = bpf_object__find_map_fd_by_name(object, "config_map");
        const int endpoints_fd = bpf_object__find_map_fd_by_name(object, "endpoints");
        const int cache_fd = bpf_object__find_map_fd_by_name(object, "query_cache");
        const int whitelist_fd = bpf_object__find_map_fd_by_name(object, "whitelist_v4");
        const int qconnect_allow_fd = bpf_object__find_map_fd_by_name(object, "qconnect_allowlist");
        const int overview_fd = bpf_object__find_map_fd_by_name(object, "overview_clients");
        const int core_programs_fd = bpf_object__find_map_fd_by_name(object, "core_programs");
        const int dpi_rules_fd = bpf_object__find_map_fd_by_name(object, "dpi_rules");
        const int geoip_fd = bpf_object__find_map_fd_by_name(object, "geoip_v4");
        const int blacklist_fd = bpf_object__find_map_fd_by_name(object, "blacklist_v4");
        const int bans_fd = bpf_object__find_map_fd_by_name(object, "bans");
        const int stats_fd = bpf_object__find_map_fd_by_name(object, "stats_map");
        const int port_rate_policies_fd = bpf_object__find_map_fd_by_name(object, "port_rate_policies");
        const int trust_clients_fd = bpf_object__find_map_fd_by_name(object, "trust_clients");
        const int failsafe_states_fd = bpf_object__find_map_fd_by_name(object, "failsafe_states");
        const int adaptive_states_fd = bpf_object__find_map_fd_by_name(object, "adaptive_states");
        expect(program_fd >= 0 && config_fd >= 0 && endpoints_fd >= 0 && cache_fd >= 0 &&
               whitelist_fd >= 0 && qconnect_allow_fd >= 0 && overview_fd >= 0 &&
               core_programs_fd >= 0 && dpi_rules_fd >= 0 && geoip_fd >= 0 &&
               blacklist_fd >= 0 && bans_fd >= 0 && stats_fd >= 0 &&
               port_rate_policies_fd >= 0 && trust_clients_fd >= 0 && failsafe_states_fd >= 0 &&
               adaptive_states_fd >= 0,
               "required descriptors");
        const std::uint32_t core_index = 0;
        const std::uint32_t post_index = 1;
        const std::uint32_t cache_index = 2;
        expect(bpf_map_update_elem(core_programs_fd, &core_index, &core_program_fd, BPF_ANY) == 0,
               "core tail-call update");
        expect(bpf_map_update_elem(core_programs_fd, &post_index, &post_program_fd, BPF_ANY) == 0,
               "post tail-call update");
        expect(bpf_map_update_elem(core_programs_fd, &cache_index, &cache_program_fd, BPF_ANY) == 0,
               "cache tail-call update");

        filter_config config {};
        config.version = FILTER_CONFIG_VERSION;
        config.generation = 7;
        config.enabled = 1;
        config.port_min = 27015;
        config.port_max = 27020;
        config.query_cache_enabled = 1;
        config.cache_tx_enabled = 1;
        config.cache_global_bytes_per_sec = 64ULL * 1024ULL * 1024ULL;
        config.cache_source_bytes_per_sec = 4ULL * 1024ULL * 1024ULL;
        update_config(config_fd, config);

        filter_endpoint_key endpoint_key {};
        expect(inet_pton(AF_INET, "203.0.113.10", &endpoint_key.addr) == 1, "endpoint address");
        endpoint_key.port = 27015;
        const filter_endpoint_value endpoint_value = {
            .generation = 7,
            .flags = FILTER_ENDPOINT_CACHE_INFO,
        };
        expect(bpf_map_update_elem(endpoints_fd, &endpoint_key, &endpoint_value, BPF_ANY) == 0,
               "endpoint map update");

        filter_cache_key cache_key = {
            .frontend_addr = endpoint_key.addr,
            .frontend_port = endpoint_key.port,
            .query_type = FILTER_QUERY_INFO,
            .reserved = 0,
        };
        filter_cache_value cache {};
        cache.hard_expiry_ns = std::numeric_limits<std::uint64_t>::max();
        cache.generation = 7;
        const std::uint8_t response[] = {0xff, 0xff, 0xff, 0xff, 0x49, 0x11, 0x22, 0x33};
        cache.payload_len = sizeof(response);
        std::memcpy(cache.payload, response, sizeof(response));
        expect(bpf_map_update_elem(cache_fd, &cache_key, &cache, BPF_ANY) == 0,
               "cache map update");

        const std::vector<std::uint8_t> info = {
            0xff, 0xff, 0xff, 0xff, 0x54,
            'S', 'o', 'u', 'r', 'c', 'e', ' ', 'E', 'n', 'g', 'i', 'n', 'e', ' ',
            'Q', 'u', 'e', 'r', 'y', 0,
        };
        auto input = packet("198.51.100.7", "203.0.113.10", 27015, info);
        std::vector<std::uint8_t> output;
        expect(run(program_fd, input, output) == XDP_TX, "cache hit should XDP_TX");
        expect(output.size() == sizeof(ethhdr) + sizeof(iphdr) + sizeof(udphdr) + sizeof(response),
               "reply frame length");
        const auto *out_eth = reinterpret_cast<const ethhdr *>(output.data());
        const auto *out_ip = reinterpret_cast<const iphdr *>(output.data() + sizeof(*out_eth));
        const auto *out_udp = reinterpret_cast<const udphdr *>(reinterpret_cast<const std::uint8_t *>(out_ip) + sizeof(*out_ip));
        expect(ntohs(out_udp->source) == 27015 && ntohs(out_udp->dest) == 40000,
               "reply UDP ports");
        expect(std::memcmp(out_udp + 1, response, sizeof(response)) == 0, "cached payload copied");
        expect(checksum(reinterpret_cast<const std::uint8_t *>(out_ip), sizeof(*out_ip)) == 0,
               "IPv4 checksum");
        const auto *addresses = reinterpret_cast<const std::uint8_t *>(&out_ip->saddr);
        std::uint32_t pseudo_sum = IPPROTO_UDP + ntohs(out_udp->len);
        for (std::size_t index = 0; index < 8; index += 2)
            pseudo_sum += (static_cast<std::uint16_t>(addresses[index]) << 8) | addresses[index + 1];
        expect(checksum(reinterpret_cast<const std::uint8_t *>(out_udp), ntohs(out_udp->len),
                        pseudo_sum) == 0,
               "UDP checksum");

        auto miss = packet("198.51.100.7", "203.0.113.11", 27015, info);
        expect(run(program_fd, miss, output) == XDP_PASS, "unknown frontend should pass");
        config.cache_only = 1;
        update_config(config_fd, config);
        expect(run(program_fd, miss, output) == XDP_DROP,
               "cache-only must drop an A2S miss instead of reaching backend");
        expect(run(program_fd, input, output) == XDP_TX,
               "cache-only must still answer a cache hit");
        config.cache_only = 0;
        update_config(config_fd, config);
        auto malformed = packet("198.51.100.8", "203.0.113.10", 27015, info, 7);
        expect(run(program_fd, malformed, output) == XDP_DROP, "protected malformed UDP should drop");

        config.query_cache_enabled = 0;
        config.max_packets_per_sec = 1;
        update_config(config_fd, config);
        const std::vector<std::uint8_t> ordinary = {'x'};
        auto endpoint_a = packet("198.51.100.9", "203.0.113.20", 27015, ordinary);
        auto endpoint_b = packet("198.51.100.9", "203.0.113.21", 27015, ordinary);
        expect(run(program_fd, endpoint_a, output) == XDP_PASS, "N is allowed");
        expect(run(program_fd, endpoint_b, output) == XDP_PASS, "destination tuple is isolated");
        expect(run(program_fd, endpoint_a, output) == XDP_DROP, "N+1 is dropped");

        config.rate_scope = FILTER_RATE_SCOPE_PER_PORT;
        update_config(config_fd, config);
        auto port_scope_a = packet("198.51.100.10", "203.0.113.20", 27015, ordinary);
        auto port_scope_b = packet("198.51.100.10", "203.0.113.21", 27015, ordinary);
        auto port_scope_other = packet("198.51.100.11", "203.0.113.20", 27016, ordinary);
        auto port_scope_first = packet("198.51.100.11", "203.0.113.20", 27015, ordinary);
        expect(run(program_fd, port_scope_a, output) == XDP_PASS,
               "per-port scope allows the first packet");
        expect(run(program_fd, port_scope_b, output) == XDP_DROP,
               "per-port scope aggregates the same port across destination addresses");
        expect(run(program_fd, port_scope_first, output) == XDP_PASS,
               "per-port scope starts an independent first port window");
        expect(run(program_fd, port_scope_other, output) == XDP_PASS,
               "per-port scope isolates different destination ports");
        expect(run(program_fd, port_scope_first, output) == XDP_DROP,
               "per-port scope limits each destination port independently");

        config.rate_scope = FILTER_RATE_SCOPE_GLOBAL;
        update_config(config_fd, config);
        auto global_scope_a = packet("198.51.100.12", "203.0.113.20", 27015, ordinary);
        auto global_scope_b = packet("198.51.100.12", "203.0.113.21", 27016, ordinary);
        expect(run(program_fd, global_scope_a, output) == XDP_PASS,
               "global scope allows the first protected packet");
        expect(run(program_fd, global_scope_b, output) == XDP_DROP,
               "global scope aggregates different destination ports");

        config.max_packets_per_sec = 0;
        config.a2s_enabled = 1;
        config.a2s_global_pps = 1;
        config.rate_scope = FILTER_RATE_SCOPE_PER_ENDPOINT;
        update_config(config_fd, config);
        auto a2s_endpoint_a = packet("198.51.100.20", "203.0.113.30", 27015, info);
        auto a2s_endpoint_b = packet("198.51.100.21", "203.0.113.31", 27015, info);
        expect(run(program_fd, a2s_endpoint_a, output) == XDP_PASS,
               "endpoint-scoped A2S global limit allows the first endpoint");
        expect(run(program_fd, a2s_endpoint_b, output) == XDP_PASS,
               "endpoint-scoped A2S global limit isolates destination addresses");

        config.rate_scope = FILTER_RATE_SCOPE_PER_PORT;
        update_config(config_fd, config);
        auto a2s_port_a = packet("198.51.100.22", "203.0.113.30", 27016, info);
        auto a2s_port_b = packet("198.51.100.23", "203.0.113.31", 27017, info);
        auto a2s_port_repeat = packet("198.51.100.24", "203.0.113.32", 27016, info);
        expect(run(program_fd, a2s_port_a, output) == XDP_PASS,
               "per-port A2S global limit starts the first port window");
        expect(run(program_fd, a2s_port_b, output) == XDP_PASS,
               "per-port A2S global limit isolates different ports");
        expect(run(program_fd, a2s_port_repeat, output) == XDP_DROP,
               "per-port A2S global limit aggregates the same port across IPs");

        config.rate_scope = FILTER_RATE_SCOPE_GLOBAL;
        update_config(config_fd, config);
        auto a2s_global_a = packet("198.51.100.25", "203.0.113.30", 27018, info);
        auto a2s_global_b = packet("198.51.100.26", "203.0.113.31", 27019, info);
        expect(run(program_fd, a2s_global_a, output) == XDP_PASS,
               "global A2S limit allows its first packet");
        expect(run(program_fd, a2s_global_b, output) == XDP_DROP,
               "global A2S limit aggregates different ports");

        config.a2s_global_pps = 0;
        config.adaptive_enabled = 1;
        config.adaptive_a2s_pps = 1;
        config.adaptive_hold_seconds = 60;
        config.rate_scope = FILTER_RATE_SCOPE_PER_PORT;
        update_config(config_fd, config);
        auto adaptive_port_a = packet("198.51.100.27", "203.0.113.30", 27020, info);
        auto adaptive_port_b = packet("198.51.100.28", "203.0.113.31", 27020, info);
        expect(run(program_fd, adaptive_port_a, output) == XDP_PASS,
               "per-port adaptive mode observes the first endpoint");
        expect(run(program_fd, adaptive_port_b, output) == XDP_PASS,
               "per-port adaptive mode observes the second endpoint");
        filter_endpoint_key adaptive_port_key {.addr = 0, .port = 27020, .reserved = 0};
        filter_adaptive_state adaptive_port_state {};
        expect(bpf_map_lookup_elem(adaptive_states_fd, &adaptive_port_key,
                                   &adaptive_port_state) == 0 &&
               adaptive_port_state.attack_until_ns != 0,
               "per-port adaptive threshold aggregates the same port across IPs");

        config.a2s_enabled = 0;
        config.a2s_global_pps = 0;
        config.adaptive_enabled = 0;
        config.rate_scope = FILTER_RATE_SCOPE_PER_ENDPOINT;
        config.port_rate_enabled = 1;
        filter_port_rate_policy port_policy {};
        port_policy.generation = config.generation;
        port_policy.enabled = 1;
        port_policy.action = FILTER_PORT_RATE_ACTION_DROP;
        port_policy.window_seconds = 60;
        port_policy.max_packets = 1;
        const std::uint32_t protected_port = 27016;
        expect(bpf_map_update_elem(port_rate_policies_fd, &protected_port, &port_policy,
                                   BPF_ANY) == 0, "port rate policy update");
        update_config(config_fd, config);
        auto port_rate_a = packet("198.51.100.18", "203.0.113.20", 27016, ordinary);
        auto port_rate_b = packet("198.51.100.18", "203.0.113.21", 27016, ordinary);
        expect(run(program_fd, port_rate_a, output) == XDP_PASS,
               "port rate permits packets at threshold");
        expect(run(program_fd, port_rate_b, output) == XDP_PASS,
               "port rate state is isolated by destination endpoint");
        expect(run(program_fd, port_rate_a, output) == XDP_DROP,
               "port rate drops packets above the configured window limit");
        config.port_rate_enabled = 0;

        config.max_packets_per_sec = 0;
        config.qconnect_enabled = 1;
        config.qconnect_csgo_mode = 0;
        config.qconnect_attempts = 0;
        config.qconnect_delay_min_ms = 0;
        config.qconnect_gate_window_ms = 5000;
        config.qconnect_allow_seconds = 6 * 3600;
        config.overview_stats_enabled = 1;
        update_config(config_fd, config);
        const std::vector<std::uint8_t> cs2_connect_payload(512, 0);
        auto cs2_connect = packet("198.51.100.29", "203.0.113.20", 27015,
                                  cs2_connect_payload);
        expect(run(program_fd, cs2_connect, output) == XDP_PASS,
               "CS2 520-byte zero-tail connect packet is recognized");
        std::uint32_t cs2_source = 0;
        expect(inet_pton(AF_INET, "198.51.100.29", &cs2_source) == 1,
               "CS2 source address");
        filter_qconnect_allow_value cs2_allow {};
        expect(bpf_map_lookup_elem(qconnect_allow_fd, &cs2_source, &cs2_allow) == 0,
               "CS2 connect packet grants admission");
        auto invalid_cs2_payload = cs2_connect_payload;
        invalid_cs2_payload[511] = 1;
        auto invalid_cs2_connect = packet("198.51.100.28", "203.0.113.20", 27015,
                                          invalid_cs2_payload);
        expect(run(program_fd, invalid_cs2_connect, output) == XDP_PASS,
               "nonzero CS2 tail is ordinary UDP when default deny is off");
        std::uint32_t invalid_cs2_source = 0;
        expect(inet_pton(AF_INET, "198.51.100.28", &invalid_cs2_source) == 1,
               "invalid CS2 source address");
        expect(bpf_map_lookup_elem(qconnect_allow_fd, &invalid_cs2_source, &cs2_allow) != 0,
               "nonzero CS2 tail must not grant admission");

        config.qconnect_default_deny = 1;
        config.qconnect_csgo_mode = 1;
        config.qconnect_attempts = 1;
        config.qconnect_delay_min_ms = 0;
        config.qconnect_gate_window_ms = 5000;
        config.qconnect_allow_seconds = 6 * 3600;
        config.overview_stats_enabled = 1;
        update_config(config_fd, config);
        const std::vector<std::uint8_t> qconnect_payload = {'q','c','o','n','n','e','c','t'};
        auto gated_ordinary = packet("198.51.100.30", "203.0.113.20", 27015, ordinary);
        auto gated_qconnect = packet("198.51.100.30", "203.0.113.20", 27015, qconnect_payload);
        expect(run(program_fd, gated_ordinary, output) == XDP_DROP,
               "default deny rejects UDP before QConnect admission");
        expect(run(program_fd, gated_qconnect, output) == XDP_DROP,
               "first QConnect attempt is gated");
        expect(run(program_fd, gated_qconnect, output) == XDP_PASS,
               "next QConnect attempt grants admission");
        expect(run(program_fd, gated_ordinary, output) == XDP_PASS,
               "admitted source may send ordinary UDP");
        std::uint32_t gated_source = 0;
        expect(inet_pton(AF_INET, "198.51.100.30", &gated_source) == 1, "gated source address");
        filter_qconnect_allow_value allow_value {};
        expect(bpf_map_lookup_elem(qconnect_allow_fd, &gated_source, &allow_value) == 0 &&
               allow_value.expires_ns > 0, "QConnect admission stored");
        filter_overview_value overview_value {};
        expect(bpf_map_lookup_elem(overview_fd, &gated_source, &overview_value) == 0 &&
               overview_value.qconnect_queries == 2, "QConnect overview count stored");

        config.qconnect_delay_min_ms = 1000;
        update_config(config_fd, config);
        auto replay_qconnect = packet("198.51.100.33", "203.0.113.20", 27015,
                                      qconnect_payload);
        expect(run(program_fd, replay_qconnect, output) == XDP_DROP,
               "first replay-protected QConnect attempt is gated");
        expect(run(program_fd, replay_qconnect, output) == XDP_DROP,
               "too-fast QConnect replay resets the gate instead of granting");
        std::uint32_t replay_source = 0;
        expect(inet_pton(AF_INET, "198.51.100.33", &replay_source) == 1,
               "replay source address");
        expect(bpf_map_lookup_elem(qconnect_allow_fd, &replay_source, &allow_value) != 0,
               "too-fast replay must not enter temporary whitelist");
        config.qconnect_delay_min_ms = 0;
        update_config(config_fd, config);

        filter_cidr_key whitelist_key {.prefix_len = 32, .addr = 0};
        expect(inet_pton(AF_INET, "198.51.100.31", &whitelist_key.addr) == 1,
               "whitelist test address");
        const std::uint8_t whitelist_value = 1;
        expect(bpf_map_update_elem(whitelist_fd, &whitelist_key, &whitelist_value, BPF_ANY) == 0,
               "whitelist update");
        config.has_whitelist = 1;
        update_config(config_fd, config);
        auto whitelisted_ordinary = packet("198.51.100.31", "203.0.113.20", 27015, ordinary);
        expect(run(program_fd, whitelisted_ordinary, output) == XDP_PASS,
               "static whitelist bypasses QConnect default deny");

        config.has_whitelist = 0;
        config.qconnect_default_deny = 0;
        config.overview_stats_enabled = 0;
        update_config(config_fd, config);
        auto untracked_qconnect = packet("198.51.100.32", "203.0.113.20", 27015,
                                         qconnect_payload);
        run(program_fd, untracked_qconnect, output);
        std::uint32_t untracked_source = 0;
        expect(inet_pton(AF_INET, "198.51.100.32", &untracked_source) == 1,
               "untracked source address");
        expect(bpf_map_lookup_elem(overview_fd, &untracked_source, &overview_value) != 0 &&
               errno == ENOENT, "disabled overview must not create source records");

        config.trust_mode_enabled = 1;
        config.normal_required_trust = 1;
        config.trust_level1_ttl_seconds = 600;
        config.trust_level2_ttl_seconds = 21600;
        config.trust_level3_ttl_seconds = 86400;
        config.qconnect_enabled = 1;
        config.qconnect_attempts = 1;
        update_config(config_fd, config);
        auto trust_ordinary = packet("198.51.100.70", "203.0.113.20", 27015, ordinary);
        auto trust_a2s = packet("198.51.100.70", "203.0.113.20", 27015, info);
        expect(run(program_fd, trust_ordinary, output) == XDP_DROP,
               "normal trust mode rejects an unknown source");
        expect(run(program_fd, trust_a2s, output) == XDP_PASS,
               "valid A2S grants trust level one");
        expect(run(program_fd, trust_ordinary, output) == XDP_PASS,
               "trust level one satisfies the normal threshold");

        auto trusted_qconnect = packet("198.51.100.71", "203.0.113.20", 27015,
                                       qconnect_payload);
        expect(run(program_fd, trusted_qconnect, output) == XDP_DROP,
               "trust source first QConnect is gated");
        expect(run(program_fd, trusted_qconnect, output) == XDP_PASS,
               "trust source second QConnect grants level two");
        std::uint32_t trusted_source = 0;
        expect(inet_pton(AF_INET, "198.51.100.71", &trusted_source) == 1,
               "trusted source address");
        filter_trust_value trust {};
        expect(bpf_map_lookup_elem(trust_clients_fd, &trusted_source, &trust) == 0 &&
               trust.level == 2, "QConnect admission stores trust level two");
        const std::vector<std::uint8_t> steamid_payload = {
            'u','s','e','r',' ','s','t','e','a','m','i','d',':','7','6','5'
        };
        auto level_one_steamid = packet("198.51.100.70", "203.0.113.20", 27015,
                                         steamid_payload);
        expect(run(program_fd, level_one_steamid, output) == XDP_PASS,
               "level one source remains admitted at the normal threshold");
        std::uint32_t level_one_source = 0;
        expect(inet_pton(AF_INET, "198.51.100.70", &level_one_source) == 1,
               "level one source address");
        expect(bpf_map_lookup_elem(trust_clients_fd, &level_one_source, &trust) == 0 &&
               trust.level == 1, "SteamID marker cannot upgrade level one without QConnect");
        auto trusted_steamid = packet("198.51.100.71", "203.0.113.20", 27015,
                                       steamid_payload);
        expect(run(program_fd, trusted_steamid, output) == XDP_PASS,
               "SteamID marker from level two source is accepted");
        expect(bpf_map_lookup_elem(trust_clients_fd, &trusted_source, &trust) == 0 &&
               trust.level == 3, "SteamID marker upgrades trust to level three");
        auto spoofed_steamid = packet("198.51.100.72", "203.0.113.20", 27015,
                                      steamid_payload);
        expect(run(program_fd, spoofed_steamid, output) == XDP_DROP,
               "SteamID marker cannot skip the QConnect trust level");
        std::uint32_t spoofed_source = 0;
        expect(inet_pton(AF_INET, "198.51.100.72", &spoofed_source) == 1,
               "spoofed source address");
        expect(bpf_map_lookup_elem(trust_clients_fd, &spoofed_source, &trust) != 0,
               "unverified SteamID source does not enter the trust map");

        config.failsafe_enabled = 1;
        config.failsafe_udp_enter_pps = 2;
        config.failsafe_udp_exit_pps = 1;
        config.failsafe_enter_seconds = 1;
        config.failsafe_exit_seconds = 1;
        update_config(config_fd, config);
        filter_endpoint_key failsafe_key {};
        expect(inet_pton(AF_INET, "203.0.113.20", &failsafe_key.addr) == 1,
               "failsafe endpoint address");
        failsafe_key.port = 27015;
        filter_failsafe_state failsafe_state {};
        failsafe_state.udp_packets = 3;
        expect(bpf_map_update_elem(failsafe_states_fd, &failsafe_key, &failsafe_state,
                                   BPF_ANY) == 0, "seed failsafe attack window");
        expect(run(program_fd, trusted_steamid, output) == XDP_PASS,
               "level three source remains available when failsafe activates");
        expect(bpf_map_lookup_elem(failsafe_states_fd, &failsafe_key, &failsafe_state) == 0 &&
               failsafe_state.active, "failsafe activates after the configured high window");
        auto failsafe_untrusted = packet("198.51.100.73", "203.0.113.20", 27015, info);
        expect(run(program_fd, failsafe_untrusted, output) == XDP_DROP,
               "active failsafe rejects sources below trust level three");
        failsafe_state.window_start_ns = 0;
        failsafe_state.udp_packets = 0;
        failsafe_state.a2s_packets = 0;
        failsafe_state.qconnect_packets = 0;
        failsafe_state.low_seconds = 0;
        expect(bpf_map_update_elem(failsafe_states_fd, &failsafe_key, &failsafe_state,
                                   BPF_ANY) == 0, "seed failsafe recovery window");
        expect(run(program_fd, trusted_steamid, output) == XDP_PASS,
               "trusted source passes during failsafe recovery");
        expect(bpf_map_lookup_elem(failsafe_states_fd, &failsafe_key, &failsafe_state) == 0 &&
               !failsafe_state.active, "failsafe exits after the configured low window");
        config.failsafe_enabled = 0;
        config.trust_mode_enabled = 0;

        config.qconnect_enabled = 0;
        config.dpi_enabled = 1;
        config.dpi_rule_count = 1;
        filter_dpi_rule dpi_rule {};
        dpi_rule.generation = config.generation;
        dpi_rule.enabled = 1;
        dpi_rule.protocol = IPPROTO_UDP;
        dpi_rule.match_mode = FILTER_DPI_MATCH_CONTAINS;
        dpi_rule.action = FILTER_DPI_ACTION_BAN;
        dpi_rule.per_ip_pps = 1;
        dpi_rule.ban_seconds = 60;
        dpi_rule.pattern_len = 4;
        dpi_rule.anchor_offset = 0;
        dpi_rule.anchor_byte = 0xde;
        dpi_rule.pattern[0] = 0xde;
        dpi_rule.pattern[1] = 0xad;
        dpi_rule.pattern[2] = 0;
        dpi_rule.pattern[3] = 0xef;
        dpi_rule.pattern_mask[0] = 0xff;
        dpi_rule.pattern_mask[1] = 0xff;
        dpi_rule.pattern_mask[2] = 0;
        dpi_rule.pattern_mask[3] = 0xff;
        const std::uint32_t dpi_index = 0;
        expect(bpf_map_update_elem(dpi_rules_fd, &dpi_index, &dpi_rule, BPF_ANY) == 0,
               "DPI rule update");
        update_config(config_fd, config);
        const std::vector<std::uint8_t> dpi_payload = {0xde, 0xad, 0xbe, 0xef};
        auto dpi_packet = packet("198.51.100.50", "203.0.113.20", 27015, dpi_payload);
        expect(run(program_fd, dpi_packet, output) == XDP_PASS,
               "DPI wildcard rule permits packet at per-IP threshold");
        expect(run(program_fd, dpi_packet, output) == XDP_DROP,
               "DPI wildcard rule drops and bans above per-IP threshold");

        dpi_rule.action = FILTER_DPI_ACTION_DROP;
        dpi_rule.per_ip_pps = 0;
        dpi_rule.match_mode = FILTER_DPI_MATCH_EXACT;
        dpi_rule.pattern_len = 12;
        const std::uint8_t exact_l4[] = {0x9c, 0x40, 0x69, 0x87, 0x00, 0x0c,
                                         0x00, 0x00, 0xde, 0xad, 0xbe, 0xef};
        std::memcpy(dpi_rule.pattern, exact_l4, sizeof(exact_l4));
        std::memset(dpi_rule.pattern_mask, 0xff, sizeof(exact_l4));
        dpi_rule.anchor_offset = 0;
        dpi_rule.anchor_byte = 0x9c;
        expect(bpf_map_update_elem(dpi_rules_fd, &dpi_index, &dpi_rule, BPF_ANY) == 0,
               "exact DPI rule update");
        auto exact_packet = packet("198.51.100.51", "203.0.113.20", 27015, dpi_payload);
        expect(run(program_fd, exact_packet, output) == XDP_DROP,
               "DPI exact L4 rule drops a complete match");
        auto not_exact = packet("198.51.100.52", "203.0.113.20", 27015,
                                std::vector<std::uint8_t>{0xde, 0xad, 0xbe, 0xee});
        expect(run(program_fd, not_exact, output) == XDP_PASS,
               "DPI exact L4 rule permits a different packet");
        dpi_rule.port = 27016;
        dpi_rule.match_mode = FILTER_DPI_MATCH_CONTAINS;
        dpi_rule.pattern_len = 4;
        std::memcpy(dpi_rule.pattern, dpi_payload.data(), dpi_payload.size());
        std::memset(dpi_rule.pattern_mask, 0xff, dpi_payload.size());
        dpi_rule.anchor_offset = 0;
        dpi_rule.anchor_byte = 0xde;
        expect(bpf_map_update_elem(dpi_rules_fd, &dpi_index, &dpi_rule, BPF_ANY) == 0,
               "port-scoped DPI rule update");
        auto dpi_other_port = packet("198.51.100.53", "203.0.113.20", 27015, dpi_payload);
        auto dpi_selected_port = packet("198.51.100.53", "203.0.113.20", 27016, dpi_payload);
        expect(run(program_fd, dpi_other_port, output) == XDP_PASS,
               "DPI rule ignores other protected ports");
        expect(run(program_fd, dpi_selected_port, output) == XDP_DROP,
               "DPI rule applies to its configured port");

        config.dpi_enabled = 0;
        config.geoip_enabled = 1;
        config.geoip_mode = FILTER_GEOIP_BLACKLIST;
        filter_cidr_key geo_key {.prefix_len = 32, .addr = 0};
        expect(inet_pton(AF_INET, "198.51.100.60", &geo_key.addr) == 1, "GeoIP address");
        expect(bpf_map_update_elem(geoip_fd, &geo_key, &whitelist_value, BPF_ANY) == 0,
               "GeoIP LPM update");
        update_config(config_fd, config);
        auto geo_selected = packet("198.51.100.60", "203.0.113.20", 27015, ordinary);
        auto geo_other = packet("198.51.100.61", "203.0.113.20", 27015, ordinary);
        expect(run(program_fd, geo_selected, output) == XDP_DROP,
               "GeoIP blacklist drops selected country range");
        expect(run(program_fd, geo_other, output) == XDP_PASS,
               "GeoIP blacklist permits an unselected range");
        config.geoip_mode = FILTER_GEOIP_WHITELIST;
        update_config(config_fd, config);
        expect(run(program_fd, geo_selected, output) == XDP_PASS,
               "GeoIP whitelist permits selected country range");
        expect(run(program_fd, geo_other, output) == XDP_DROP,
               "GeoIP whitelist drops an unselected range");

        filter_client_key geo_ban_key {};
        expect(inet_pton(AF_INET, "198.51.100.60", &geo_ban_key.src_addr) == 1,
               "temporary ban source");
        expect(inet_pton(AF_INET, "203.0.113.20", &geo_ban_key.dst_addr) == 1,
               "temporary ban destination");
        geo_ban_key.dst_port = 27015;
        const TestBanEntry geo_ban {0, FILTER_BAN_DPI_RULE,
                                    std::numeric_limits<std::uint64_t>::max()};
        expect(bpf_map_update_elem(bans_fd, &geo_ban_key, &geo_ban, BPF_ANY) == 0,
               "temporary ban update");
        const auto banned_before = read_stat(stats_fd, FILTER_STAT_DROP_BANNED);
        const auto geo_before_ban = read_stat(stats_fd, FILTER_STAT_DROP_GEOIP);
        expect(run(program_fd, geo_selected, output) == XDP_DROP,
               "temporary blacklist has priority over GeoIP whitelist");
        expect(read_stat(stats_fd, FILTER_STAT_DROP_BANNED) == banned_before + 1 &&
               read_stat(stats_fd, FILTER_STAT_DROP_GEOIP) == geo_before_ban,
               "temporary blacklist records the drop before GeoIP");
        expect(bpf_map_delete_elem(bans_fd, &geo_ban_key) == 0, "temporary ban delete");

        expect(bpf_map_update_elem(blacklist_fd, &geo_key, &whitelist_value, BPF_ANY) == 0,
               "static blacklist update");
        config.has_blacklist = 1;
        update_config(config_fd, config);
        const auto blacklist_before = read_stat(stats_fd, FILTER_STAT_DROP_BLACKLIST);
        const auto geo_before_blacklist = read_stat(stats_fd, FILTER_STAT_DROP_GEOIP);
        expect(run(program_fd, geo_selected, output) == XDP_DROP,
               "static blacklist has priority over GeoIP whitelist");
        expect(read_stat(stats_fd, FILTER_STAT_DROP_BLACKLIST) == blacklist_before + 1 &&
               read_stat(stats_fd, FILTER_STAT_DROP_GEOIP) == geo_before_blacklist,
               "static blacklist records the drop before GeoIP");
        config.has_blacklist = 0;
        expect(bpf_map_delete_elem(blacklist_fd, &geo_key) == 0, "static blacklist delete");

        filter_cidr_key geo_whitelist_key {.prefix_len = 32, .addr = 0};
        expect(inet_pton(AF_INET, "198.51.100.61", &geo_whitelist_key.addr) == 1,
               "GeoIP bypass whitelist address");
        expect(bpf_map_update_elem(whitelist_fd, &geo_whitelist_key, &whitelist_value, BPF_ANY) == 0,
               "GeoIP bypass whitelist update");
        config.has_whitelist = 1;
        update_config(config_fd, config);
        const auto geo_before_whitelist = read_stat(stats_fd, FILTER_STAT_DROP_GEOIP);
        expect(run(program_fd, geo_other, output) == XDP_PASS,
               "static whitelist bypasses GeoIP whitelist mode");
        expect(read_stat(stats_fd, FILTER_STAT_DROP_GEOIP) == geo_before_whitelist,
               "static whitelist does not enter GeoIP policy");

        std::cout << "XDP tests passed\n";
        bpf_object__close(object);
        return 0;
    } catch (...) {
        bpf_object__close(object);
        throw;
    }
}
