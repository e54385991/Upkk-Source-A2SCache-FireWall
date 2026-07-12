#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/pkt_cls.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "filter_shared.h"

#define FILTER_IP_OFFSET_MASK 0x1fff
#define FILTER_IP_MORE_FRAGMENTS 0x2000
#define FILTER_MAX_CLIENT_STATES 262144
#define FILTER_MAX_BANS 131072
#define FILTER_MAX_FRAGMENTS 65536

struct filter_vlan_hdr {
    __be16 tci;
    __be16 encapsulated_proto;
};

struct filter_lock_value {
    struct bpf_spin_lock lock;
};

struct filter_ban_entry {
    struct bpf_spin_lock lock;
    __u32 reasons;
    __u64 until_ns;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct filter_config);
} config_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct filter_cidr_key);
    __type(value, __u8);
} whitelist_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct filter_cidr_key);
    __type(value, __u8);
} blacklist_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 524288);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct filter_cidr_key);
    __type(value, __u8);
} geoip_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, FILTER_MAX_DPI_RULES);
    __type(key, __u32);
    __type(value, struct filter_dpi_rule);
} dpi_rules SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, FILTER_MAX_DPI_SOURCES);
    __type(key, struct filter_dpi_source_key);
    __type(value, struct filter_dpi_rate_value);
} dpi_source_rates SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, FILTER_MAX_DPI_RULES);
    __type(key, __u32);
    __type(value, struct filter_dpi_rate_value);
} dpi_global_rates SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, FILTER_MAX_DPI_SOURCES);
    __type(key, struct filter_dpi_source_key);
    __type(value, struct filter_dpi_allow_value);
} dpi_allowlist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, struct filter_port_rate_policy);
} port_rate_policies SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, FILTER_MAX_PORT_RATE_SOURCES);
    __type(key, struct filter_port_rate_key);
    __type(value, struct filter_port_rate_value);
} port_rate_sources SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u32);
} core_programs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, FILTER_MAX_CLIENT_STATES);
    __type(key, struct filter_client_key);
    __type(value, struct filter_client_state);
} client_states SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct filter_client_state);
} client_state_scratch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, FILTER_MAX_BANS);
    __type(key, struct filter_client_key);
    __type(value, struct filter_ban_entry);
} bans SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, FILTER_LOCK_SHARDS);
    __type(key, __u32);
    __type(value, struct filter_lock_value);
} state_locks SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, FILTER_MAX_ENDPOINTS);
    __type(key, struct filter_endpoint_key);
    __type(value, struct filter_global_rate);
} a2s_global_rate SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, FILTER_MAX_FRAGMENTS);
    __type(key, struct filter_fragment_key);
    __type(value, struct filter_fragment_value);
} protected_fragments SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, FILTER_MAX_ENDPOINTS);
    __type(key, struct filter_endpoint_key);
    __type(value, struct filter_endpoint_value);
} endpoints SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, FILTER_MAX_ENDPOINTS);
    __type(key, struct filter_endpoint_key);
    __type(value, struct filter_adaptive_state);
} adaptive_states SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, FILTER_MAX_TRUST_CLIENTS);
    __type(key, __u32);
    __type(value, struct filter_trust_value);
} trust_clients SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, FILTER_MAX_ENDPOINTS);
    __type(key, struct filter_endpoint_key);
    __type(value, struct filter_failsafe_state);
} failsafe_states SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct filter_failsafe_state);
} failsafe_scratch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, FILTER_MAX_CACHE_ENTRIES);
    __type(key, struct filter_cache_key);
    __type(value, struct filter_cache_value);
} query_cache SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, FILTER_MAX_CLIENT_STATES);
    __type(key, struct filter_challenge_key);
    __type(value, struct filter_challenge_value);
} client_challenges SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct filter_budget_value);
} global_reply_budget SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, FILTER_MAX_CLIENT_STATES);
    __type(key, struct filter_client_key);
    __type(value, struct filter_budget_value);
} source_reply_budgets SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, FILTER_MAX_FORWARD_RULES);
    __type(key, struct filter_forward_rule_key);
    __type(value, struct filter_forward_rule_value);
} forward_rules SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, FILTER_MAX_FORWARD_RULES);
    __type(key, struct filter_forward_rule_key);
    __type(value, struct filter_forward_allocator);
} forward_allocators SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, FILTER_MAX_FORWARD_CONNECTIONS);
    __type(key, struct filter_forward_conn_key);
    __type(value, struct filter_forward_conn_value);
} forward_connections SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, FILTER_MAX_FORWARD_CONNECTIONS);
    __type(key, struct filter_forward_reverse_key);
    __type(value, struct filter_forward_reverse_value);
} forward_reverse SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, FILTER_MAX_FORWARD_CONNECTIONS);
    __type(key, struct filter_tc_reverse_key);
    __type(value, struct filter_tc_reverse_value);
} tc_forward_reverse SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, FILTER_MAX_QCONNECT_ALLOW);
    __type(key, __u32);
    __type(value, struct filter_qconnect_allow_value);
} qconnect_allowlist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, FILTER_MAX_OVERVIEW_CLIENTS);
    __type(key, __u32);
    __type(value, struct filter_overview_value);
} overview_clients SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct filter_stats);
} stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1U << 20);
} capture_events SEC(".maps");

static __always_inline int pass_packet(struct filter_stats *stats)
{
    if (stats)
        stats->values[FILTER_STAT_PASSED_PACKETS]++;
    return XDP_PASS;
}

static __always_inline int tail_post_or_pass(struct xdp_md *ctx,
                                              struct filter_stats *stats)
{
    bpf_tail_call(ctx, &core_programs, 1);
    return pass_packet(stats);
}

static __always_inline int tail_cache_or_pass(struct xdp_md *ctx,
                                               struct filter_stats *stats)
{
    bpf_tail_call(ctx, &core_programs, 2);
    return pass_packet(stats);
}

static __always_inline int drop_packet(struct filter_stats *stats, enum filter_stat_id reason)
{
    if (stats) {
        stats->values[FILTER_STAT_DROPPED_PACKETS]++;
        stats->values[reason]++;
    }
    return XDP_DROP;
}

static __always_inline int malformed_packet(struct filter_stats *stats, int protected)
{
    if (stats) {
        stats->values[FILTER_STAT_MALFORMED_PACKETS]++;
        if (protected)
            stats->values[FILTER_STAT_DROPPED_PACKETS]++;
    }
    return protected ? XDP_DROP : pass_packet(stats);
}

static __always_inline int qconnect_access_allowed(__u32 source, __u64 now,
                                                    struct filter_stats *stats)
{
    struct filter_qconnect_allow_value *entry =
        bpf_map_lookup_elem(&qconnect_allowlist, &source);
    if (!entry)
        return 0;
    if (entry->expires_ns <= now) {
        bpf_map_delete_elem(&qconnect_allowlist, &source);
        return 0;
    }
    if (stats)
        stats->values[FILTER_STAT_QCONNECT_ALLOW_HIT]++;
    return 1;
}

static __always_inline void grant_qconnect_access(__u32 source, __u64 now,
                                                   const struct filter_config *cfg,
                                                   struct filter_stats *stats)
{
    struct filter_qconnect_allow_value value = {
        .expires_ns = now + (__u64)cfg->qconnect_allow_seconds * FILTER_ONE_SECOND_NS,
    };
    if (cfg->qconnect_allow_seconds &&
        bpf_map_update_elem(&qconnect_allowlist, &source, &value, BPF_ANY) == 0 && stats)
        stats->values[FILTER_STAT_QCONNECT_GRANTED]++;
}

static __always_inline void observe_overview(const struct filter_config *cfg,
                                              __u32 source, __u64 now,
                                              int a2s, int qconnect)
{
    struct filter_overview_value initial = {};
    struct filter_overview_value *entry;

    if (!cfg->overview_stats_enabled || (!a2s && !qconnect))
        return;
    initial.last_seen_ns = now;
    bpf_map_update_elem(&overview_clients, &source, &initial, BPF_NOEXIST);
    entry = bpf_map_lookup_elem(&overview_clients, &source);
    if (!entry)
        return;
    entry->last_seen_ns = now;
    if (a2s) {
        entry->last_a2s_ns = now;
        __sync_fetch_and_add(&entry->a2s_queries, 1);
    }
    if (qconnect) {
        entry->last_qconnect_ns = now;
        __sync_fetch_and_add(&entry->qconnect_queries, 1);
    }
}

static __always_inline int is_vlan(__u16 protocol)
{
    return protocol == bpf_htons(ETH_P_8021Q) || protocol == bpf_htons(ETH_P_8021AD);
}

static __always_inline int is_protected_port(const struct filter_config *cfg, __u16 port)
{
    return port >= cfg->port_min && port <= cfg->port_max;
}

static __always_inline __u32 client_lock_index(const struct filter_client_key *key)
{
    return (key->src_addr ^ key->dst_addr ^ (__u32)key->dst_port) & (FILTER_LOCK_SHARDS - 1U);
}

static __always_inline __u32 endpoint_lock_index(const struct filter_endpoint_key *key)
{
    return (key->addr ^ (__u32)key->port) & (FILTER_LOCK_SHARDS - 1U);
}

static __always_inline void scoped_endpoint_key(const struct filter_config *cfg,
                                                 __u32 destination, __u16 port,
                                                 struct filter_endpoint_key *key)
{
    key->addr = cfg->rate_scope == FILTER_RATE_SCOPE_PER_ENDPOINT ? destination : 0;
    key->port = cfg->rate_scope == FILTER_RATE_SCOPE_GLOBAL ? 0 : port;
    key->reserved = 0;
}

static __always_inline void scoped_client_key(const struct filter_config *cfg,
                                               __u32 source, __u32 destination,
                                               __u16 port,
                                               struct filter_client_key *key)
{
    key->src_addr = source;
    key->dst_addr = cfg->rate_scope == FILTER_RATE_SCOPE_PER_ENDPOINT ? destination : 0;
    key->dst_port = cfg->rate_scope == FILTER_RATE_SCOPE_GLOBAL ? 0 : port;
    key->reserved = 0;
}

#define FILTER_QCONNECT_SCAN_LIMIT 1500U

struct filter_qconnect_scan_ctx {
    const __u8 *payload;
    const __u8 *payload_end;
    __u32 payload_len;
    __u32 scan_text;
    __u32 text_found;
    __u32 zero_tail_valid;
    __u32 failed;
};

static long filter_qconnect_scan_loop(__u32 raw_index, void *opaque)
{
    struct filter_qconnect_scan_ctx *ctx = opaque;
    const __u8 *p;
    __u32 index = raw_index & 0x7ffU;
    __u64 word;

    if (index >= FILTER_QCONNECT_SCAN_LIMIT || index >= ctx->payload_len)
        return 1;
    p = ctx->payload + index;
    if (p + 1 > ctx->payload_end) {
        ctx->failed = 1;
        return 1;
    }

    /* CS2 connect signature: a 520-byte UDP datagram (512-byte payload) with
     * every byte from offset 27 through 511 zero. */
    if (ctx->zero_tail_valid && index >= 27U && index < 512U && p[0] != 0)
        ctx->zero_tail_valid = 0;

    /* Legacy CSGO mode used strstr over the normalized packet buffer. Keep
     * the same case-insensitive substring semantics, but with hard bounds. */
    if (ctx->scan_text && !ctx->text_found && index + 8U <= ctx->payload_len &&
        p + 8 <= ctx->payload_end) {
        __builtin_memcpy(&word, p, sizeof(word));
        if ((word | 0x2020202020202020ULL) == 0x7463656e6e6f6371ULL) {
            ctx->text_found = 1;
            return 1;
        }
    }
    return 0;
}

static __always_inline int is_qconnect(const struct filter_config *cfg,
                                        const __u8 *payload, const __u8 *payload_end,
                                        __u32 payload_len)
{
    struct filter_qconnect_scan_ctx scan = {
        .payload = payload,
        .payload_end = payload_end,
        .payload_len = payload_len,
        .scan_text = cfg->qconnect_csgo_mode,
        .zero_tail_valid = payload_len == 512U,
    };

    if (payload_len < 8U && !scan.zero_tail_valid)
        return 0;
    barrier_var(payload);
    barrier_var(payload_end);
    bpf_loop(FILTER_QCONNECT_SCAN_LIMIT, filter_qconnect_scan_loop, &scan, 0);
    return !scan.failed && (scan.zero_tail_valid || scan.text_found);
}

struct filter_trust_scan_ctx {
    struct xdp_md *xdp;
    __u32 base_offset;
    __u32 scan_limit;
    __u32 found;
};

static long filter_trust_scan_loop(__u32 raw_index, void *opaque)
{
    struct filter_trust_scan_ctx *ctx = opaque;
    __u32 index = raw_index & 0x7ffU;
    __u8 sample[8];

    if (ctx->found || index >= ctx->scan_limit || index + 7U > ctx->scan_limit)
        return 1;
    __builtin_memset(sample, 0, sizeof(sample));
    if (bpf_xdp_load_bytes(ctx->xdp, ctx->base_offset + index, sample, 7) != 0)
        return 1;
#pragma clang loop unroll(full)
    for (__u32 i = 0; i < 7; ++i) {
        if (sample[i] >= 'a' && sample[i] <= 'z')
            sample[i] -= ('a' - 'A');
    }
    if (sample[0] == 'S' && sample[1] == 'T' && sample[2] == 'E' &&
        sample[3] == 'A' && sample[4] == 'M' && sample[5] == 'I' &&
        sample[6] == 'D') {
        ctx->found = 1;
        return 1;
    }
    return 0;
}

static __attribute__((noinline)) int contains_steamid(struct xdp_md *xdp,
                                                       __u32 base_offset,
                                                       __u32 payload_len)
{
    struct filter_trust_scan_ctx scan = {
        .xdp = xdp,
        .base_offset = base_offset,
        .scan_limit = payload_len,
    };
    bpf_loop(FILTER_TRUST_SCAN_MAX, filter_trust_scan_loop, &scan, 0);
    return scan.found;
}

/* Returns whether the packet is A2S and separately marks cache-safe requests. */
static __always_inline int classify_a2s(const __u8 *payload, const __u8 *payload_end,
                                         __u32 payload_len, __u8 *query_type,
                                         __u8 *cache_eligible, __u32 *challenge)
{
    static const char info_query[] = "Source Engine Query";
    __u32 index;

    /* Preserve the fixed packet bounds checks when clang 19 inlines this
     * classifier after the variable UDP-length validation. */
    barrier_var(payload);
    barrier_var(payload_end);
    *query_type = FILTER_QUERY_NONE;
    *cache_eligible = 0;
    *challenge = 0;
    if (payload_len < 5 || payload + 5 > payload_end ||
        payload[0] != 0xff || payload[1] != 0xff ||
        payload[2] != 0xff || payload[3] != 0xff)
        return 0;

    if (payload[4] == 0x54) {
        *query_type = FILTER_QUERY_INFO;
        if (payload_len < 25 || payload + 25 > payload_end)
            return 1;
#pragma clang loop unroll(full)
        for (index = 0; index < sizeof(info_query); ++index) {
            if (payload[5 + index] != (__u8)info_query[index])
                return 1;
        }
        if (payload_len == 25) {
            *cache_eligible = 1;
        } else if (payload_len == 29 && payload + 29 <= payload_end) {
            __builtin_memcpy(challenge, payload + 25, sizeof(*challenge));
            *cache_eligible = 1;
        }
        return 1;
    }

    if (payload[4] == 0x55 || payload[4] == 0x56) {
        *query_type = payload[4] == 0x55 ? FILTER_QUERY_PLAYER : FILTER_QUERY_RULES;
        if (payload_len == 9 && payload + 9 <= payload_end) {
            __builtin_memcpy(challenge, payload + 5, sizeof(*challenge));
            *cache_eligible = 1;
        }
        return 1;
    }
    return 0;
}

static __always_inline __u64 update_global_a2s_rate(const struct filter_endpoint_key *key,
                                                    __u64 now, __u32 limit)
{
    struct filter_global_rate initial = {.window_start_ns = now};
    struct filter_global_rate *rate;
    __u64 old;

    bpf_map_update_elem(&a2s_global_rate, key, &initial, BPF_NOEXIST);
    rate = bpf_map_lookup_elem(&a2s_global_rate, key);
    if (!rate)
        return 0;
    old = rate->window_start_ns;
    if (now - old >= FILTER_ONE_SECOND_NS &&
        __sync_bool_compare_and_swap(&rate->window_start_ns, old, now))
        __sync_lock_test_and_set(&rate->packets, 0);
    if (rate->packets > limit)
        return rate->packets;
    return __sync_add_and_fetch(&rate->packets, 1);
}

static __always_inline int client_is_banned(const struct filter_client_key *key, __u64 now)
{
    struct filter_ban_entry *entry = bpf_map_lookup_elem(&bans, key);
    int banned = 0;

    if (!entry)
        return 0;
    bpf_spin_lock(&entry->lock);
    banned = entry->until_ns > now;
    bpf_spin_unlock(&entry->lock);
    if (!banned)
        bpf_map_delete_elem(&bans, key);
    return banned;
}

static __always_inline void ban_client(const struct filter_client_key *key, __u64 now,
                                        __u32 seconds, __u32 reason,
                                        struct filter_stats *stats)
{
    struct filter_ban_entry initial = {
        .reasons = reason,
        .until_ns = now + (__u64)seconds * FILTER_ONE_SECOND_NS,
    };
    struct filter_ban_entry *entry;
    __u64 until;

    if (seconds == 0)
        return;
    if (bpf_map_update_elem(&bans, key, &initial, BPF_NOEXIST) == 0)
        return;
    entry = bpf_map_lookup_elem(&bans, key);
    if (!entry) {
        if (stats)
            stats->values[FILTER_STAT_BAN_INSERT_FAILED]++;
        return;
    }
    until = initial.until_ns;
    bpf_spin_lock(&entry->lock);
    if (until > entry->until_ns)
        entry->until_ns = until;
    entry->reasons |= reason;
    bpf_spin_unlock(&entry->lock);
}

static __always_inline int evaluate_port_rate(const struct filter_config *cfg,
                                               __u32 src_addr, __u32 dst_addr,
                                               __u16 dst_port, __u64 now,
                                               struct filter_stats *stats)
{
    __u32 policy_key = dst_port;
    struct filter_port_rate_policy *policy;
    struct filter_port_rate_key key = {
        .src_addr = src_addr,
        .dst_addr = dst_addr,
        .dst_port = dst_port,
    };
    struct filter_port_rate_value initial = {.window_start_ns = now};
    struct filter_port_rate_value *rate;
    __u64 window;
    __u64 count;

    if (!cfg->port_rate_enabled)
        return -1;
    policy = bpf_map_lookup_elem(&port_rate_policies, &policy_key);
    if (!policy || !policy->enabled || policy->generation != cfg->generation ||
        !policy->window_seconds || !policy->max_packets)
        return -1;
    if (stats)
        stats->values[FILTER_STAT_PORT_RATE_MATCHES]++;
    bpf_map_update_elem(&port_rate_sources, &key, &initial, BPF_NOEXIST);
    rate = bpf_map_lookup_elem(&port_rate_sources, &key);
    if (!rate)
        return -1;
    window = (__u64)policy->window_seconds * FILTER_ONE_SECOND_NS;
    if (now - rate->window_start_ns >= window) {
        rate->window_start_ns = now;
        rate->packets = 0;
    }
    count = __sync_add_and_fetch(&rate->packets, 1);
    if (count <= policy->max_packets)
        return -1;
    if (policy->action == FILTER_PORT_RATE_ACTION_BAN) {
        struct filter_client_key client = {
            .src_addr = src_addr,
            .dst_addr = dst_addr,
            .dst_port = dst_port,
        };
        ban_client(&client, now, policy->ban_seconds, FILTER_BAN_PORT_RATE, stats);
        if (stats)
            stats->values[FILTER_STAT_PORT_RATE_BANS]++;
    }
    return drop_packet(stats, FILTER_STAT_DROP_PORT_RATE);
}

struct filter_dpi_scan_ctx {
    struct xdp_md *xdp;
    const struct filter_dpi_rule *rule;
    __u32 base_offset;
    __u32 scan_limit;
    __u8 matched;
};

static long filter_dpi_scan_loop(__u32 offset, void *opaque)
{
    struct filter_dpi_scan_ctx *ctx = opaque;
    const struct filter_dpi_rule *rule = ctx->rule;
    __u8 sample[FILTER_DPI_PATTERN_MAX];
    __u32 mismatch = 0;
    __u32 index;
    __u32 pattern_len;
    __u32 anchor;

    if (offset >= ctx->scan_limit)
        return 1;
    pattern_len = rule->pattern_len;
    if (!pattern_len || pattern_len > FILTER_DPI_PATTERN_MAX)
        return 1;
    anchor = rule->anchor_offset;
    if (anchor >= pattern_len)
        return 1;
    __builtin_memset(sample, 0, sizeof(sample));
    if (bpf_xdp_load_bytes(ctx->xdp, ctx->base_offset + offset, sample, pattern_len) != 0)
        return 1;
    if (sample[anchor] != rule->anchor_byte)
        return 0;
#pragma clang loop unroll(full)
    for (index = 0; index < FILTER_DPI_PATTERN_MAX; ++index) {
        if (index < rule->pattern_len)
            mismatch |= (sample[index] ^ rule->pattern[index]) & rule->pattern_mask[index];
    }
    if (!mismatch) {
        ctx->matched = 1;
        return 1;
    }
    return 0;
}

static __attribute__((noinline)) int dpi_rule_matches(const struct filter_dpi_rule *rule,
                                                       struct xdp_md *xdp,
                                                       __u32 l4_offset, __u32 length)
{
    struct filter_dpi_scan_ctx scan = {
        .xdp = xdp,
        .rule = rule,
        .base_offset = l4_offset,
    };
    __u32 possible;

    if (rule->length_op == FILTER_DPI_LENGTH_EQUAL && length != rule->length_value)
        return 0;
    if (rule->length_op == FILTER_DPI_LENGTH_LESS && length >= rule->length_value)
        return 0;
    if (rule->length_op == FILTER_DPI_LENGTH_GREATER && length <= rule->length_value)
        return 0;
    if (!rule->pattern_len)
        return 1;
    if (length < rule->pattern_len)
        return 0;
    if (rule->match_mode == FILTER_DPI_MATCH_EXACT) {
        if (length != rule->pattern_len)
            return 0;
        scan.scan_limit = 1;
    } else {
        possible = length - rule->pattern_len + 1;
        scan.scan_limit = possible < FILTER_DPI_SCAN_MAX ? possible : FILTER_DPI_SCAN_MAX;
    }
    bpf_loop(FILTER_DPI_SCAN_MAX, filter_dpi_scan_loop, &scan, 0);
    return scan.matched;
}

static __always_inline __u64 dpi_rate_increment(struct filter_dpi_rate_value *rate,
                                                 __u64 now)
{
    __u64 old = rate->window_start_ns;
    if (now - old >= FILTER_ONE_SECOND_NS &&
        __sync_bool_compare_and_swap(&rate->window_start_ns, old, now))
        __sync_lock_test_and_set(&rate->packets, 0);
    return __sync_add_and_fetch(&rate->packets, 1);
}

struct filter_dpi_eval_ctx {
    const struct filter_config *cfg;
    struct filter_stats *stats;
    struct xdp_md *xdp;
    __u64 now;
    __u32 l4_offset;
    __u32 l4_len;
    __u32 src_addr;
    __u32 dst_addr;
    __u16 dst_port;
    __u8 protocol;
    int result;
};

/* Returns -2 when this rule did not match, -1 when it matched and allows the
 * packet, otherwise an XDP action. */
static __attribute__((noinline)) int evaluate_dpi_rule(struct filter_dpi_eval_ctx *ctx,
                                                        __u32 rule_index)
{
        struct filter_dpi_rule *rule;
        struct filter_dpi_source_key source_key = {};
        struct filter_dpi_rate_value initial = {};
        struct filter_dpi_rate_value *source_rate;
        struct filter_dpi_rate_value *global_rate;
        struct filter_dpi_allow_value *allowed;
        __u64 source_count;
        __u64 global_count;
        int threshold;

        if (rule_index >= ctx->cfg->dpi_rule_count)
            return -2;
        rule = bpf_map_lookup_elem(&dpi_rules, &rule_index);
        if (!rule || !rule->enabled || rule->generation != ctx->cfg->generation ||
            rule->protocol != ctx->protocol || (rule->port && rule->port != ctx->dst_port) ||
            !dpi_rule_matches(rule, ctx->xdp, ctx->l4_offset, ctx->l4_len))
            return -2;
        if (ctx->stats)
            ctx->stats->values[FILTER_STAT_DPI_MATCHES]++;
        source_key.src_addr = ctx->src_addr;
        source_key.rule_id = (__u16)rule_index;
        allowed = bpf_map_lookup_elem(&dpi_allowlist, &source_key);
        if (allowed) {
            if (allowed->expires_ns > ctx->now)
                return -1;
            bpf_map_delete_elem(&dpi_allowlist, &source_key);
        }
        initial.window_start_ns = ctx->now;
        bpf_map_update_elem(&dpi_source_rates, &source_key, &initial, BPF_NOEXIST);
        source_rate = bpf_map_lookup_elem(&dpi_source_rates, &source_key);
        global_rate = bpf_map_lookup_elem(&dpi_global_rates, &rule_index);
        if (!source_rate || !global_rate)
            return drop_packet(ctx->stats, FILTER_STAT_DROP_DPI_RATE);
        source_count = dpi_rate_increment(source_rate, ctx->now);
        global_count = dpi_rate_increment(global_rate, ctx->now);
        threshold = (!rule->per_ip_pps && !rule->global_pps) ||
                    (rule->per_ip_pps && source_count > rule->per_ip_pps) ||
                    (rule->global_pps && global_count > rule->global_pps);
        if (!threshold)
            return -1;
        if (rule->action == FILTER_DPI_ACTION_GATE) {
            __u64 delay = ctx->now - source_rate->last_gate_ns;
            __u64 minimum = (__u64)rule->gate_min_ms * 1000000ULL;
            __u64 maximum = (__u64)rule->gate_max_ms * 1000000ULL;
            if (source_rate->gate_attempts && (delay <= minimum || delay >= maximum))
                source_rate->gate_attempts = 0;
            source_rate->last_gate_ns = ctx->now;
            source_rate->gate_attempts++;
            if (source_rate->gate_attempts <= rule->gate_attempts)
                return drop_packet(ctx->stats, FILTER_STAT_DROP_DPI_GATE);
            if (rule->gate_allow_seconds) {
                struct filter_dpi_allow_value grant = {
                    .expires_ns = ctx->now + (__u64)rule->gate_allow_seconds * FILTER_ONE_SECOND_NS,
                };
                bpf_map_update_elem(&dpi_allowlist, &source_key, &grant, BPF_ANY);
            }
            if (ctx->stats)
                ctx->stats->values[FILTER_STAT_DPI_GATE_GRANTED]++;
            return -1;
        }
        if (rule->action == FILTER_DPI_ACTION_BAN) {
            struct filter_client_key client = {
                .src_addr = ctx->src_addr,
                .dst_addr = ctx->dst_addr,
                .dst_port = ctx->dst_port,
            };
            ban_client(&client, ctx->now, rule->ban_seconds, FILTER_BAN_DPI_RULE, ctx->stats);
        }
        return drop_packet(ctx->stats, FILTER_STAT_DROP_DPI_RATE);
}

static long filter_dpi_rule_loop(__u32 rule_index, void *opaque)
{
    struct filter_dpi_eval_ctx *ctx = opaque;
    int result = evaluate_dpi_rule(ctx, rule_index);
    if (result == -2)
        return 0;
    ctx->result = result;
    return 1;
}

static __attribute__((noinline)) int evaluate_dpi(struct filter_dpi_eval_ctx *ctx)
{
    ctx->result = -1;
    bpf_loop(FILTER_MAX_DPI_RULES, filter_dpi_rule_loop, ctx, 0);
    return ctx->result;
}

static __always_inline int observe_adaptive(const struct filter_config *cfg,
                                             const struct filter_endpoint_key *key,
                                             __u64 now, int a2s, int qconnect,
                                             int baseline_violation,
                                             struct filter_stats *stats)
{
    struct filter_adaptive_state initial = {.window_start_ns = now};
    struct filter_adaptive_state *state;
    struct filter_lock_value *lock;
    __u32 lock_index;
    int activate = 0;
    int active = 0;

    if (!cfg->adaptive_enabled)
        return 0;
    bpf_map_update_elem(&adaptive_states, key, &initial, BPF_NOEXIST);
    state = bpf_map_lookup_elem(&adaptive_states, key);
    lock_index = endpoint_lock_index(key);
    lock = bpf_map_lookup_elem(&state_locks, &lock_index);
    if (!state || !lock)
        return 0;

    bpf_spin_lock(&lock->lock);
    if (now - state->window_start_ns >= FILTER_ONE_SECOND_NS) {
        state->window_start_ns = now;
        state->a2s_packets = 0;
        state->qconnect_packets = 0;
        state->baseline_violations = 0;
    }
    if (a2s)
        state->a2s_packets++;
    if (qconnect)
        state->qconnect_packets++;
    if (baseline_violation)
        state->baseline_violations++;
    if ((cfg->adaptive_a2s_pps && state->a2s_packets > cfg->adaptive_a2s_pps) ||
        (cfg->adaptive_qconnect_pps && state->qconnect_packets > cfg->adaptive_qconnect_pps) ||
        (cfg->adaptive_violation_pps &&
         state->baseline_violations > cfg->adaptive_violation_pps))
        activate = 1;
    if (activate) {
        if (state->attack_until_ns <= now && stats)
            stats->values[FILTER_STAT_ADAPTIVE_ACTIVATIONS]++;
        state->attack_until_ns = now + (__u64)cfg->adaptive_hold_seconds * FILTER_ONE_SECOND_NS;
    }
    active = state->attack_until_ns > now;
    bpf_spin_unlock(&lock->lock);
    return active;
}

static __always_inline int adaptive_is_active(const struct filter_config *cfg,
                                               const struct filter_endpoint_key *key,
                                               __u64 now)
{
    struct filter_adaptive_state *state;

    if (!cfg->adaptive_enabled)
        return 0;
    state = bpf_map_lookup_elem(&adaptive_states, key);
    return state && state->attack_until_ns > now;
}

static __always_inline __u8 trust_level(__u32 source, __u64 now)
{
    struct filter_trust_value *trust = bpf_map_lookup_elem(&trust_clients, &source);
    if (!trust)
        return 0;
    if (trust->expires_ns <= now) {
        bpf_map_delete_elem(&trust_clients, &source);
        return 0;
    }
    return trust->level;
}

static __always_inline void raise_trust(const struct filter_config *cfg, __u32 source,
                                         __u8 level, __u64 now,
                                         struct filter_stats *stats)
{
    struct filter_trust_value *current;
    struct filter_trust_value next = {};
    __u32 ttl = level == 3 ? cfg->trust_level3_ttl_seconds :
                level == 2 ? cfg->trust_level2_ttl_seconds : cfg->trust_level1_ttl_seconds;
    if (!cfg->trust_mode_enabled || !ttl)
        return;
    current = bpf_map_lookup_elem(&trust_clients, &source);
    if (current && current->expires_ns > now && current->level > level)
        return;
    next.level = level;
    next.expires_ns = now + (__u64)ttl * FILTER_ONE_SECOND_NS;
    if (bpf_map_update_elem(&trust_clients, &source, &next, BPF_ANY) == 0 && stats) {
        if (level == 1) stats->values[FILTER_STAT_TRUST_LEVEL1]++;
        else if (level == 2) stats->values[FILTER_STAT_TRUST_LEVEL2]++;
        else if (level == 3) stats->values[FILTER_STAT_TRUST_LEVEL3]++;
    }
}

static __always_inline int failsafe_above(__u32 value, __u32 threshold)
{
    return threshold && value > threshold;
}

static __always_inline int failsafe_below(__u32 value, __u32 threshold)
{
    return !threshold || value < threshold;
}

static __attribute__((noinline)) int observe_failsafe(const struct filter_config *cfg,
                                                       const struct filter_endpoint_key *key,
                                                       __u64 now, int a2s, int qconnect)
{
    __u32 zero = 0;
    struct filter_failsafe_state *initial;
    struct filter_failsafe_state *state;
    struct filter_lock_value *lock;
    struct filter_stats *local_stats;
    __u32 lock_index;
    int active;

    if (!cfg->failsafe_enabled)
        return 0;
    initial = bpf_map_lookup_elem(&failsafe_scratch, &zero);
    local_stats = bpf_map_lookup_elem(&stats_map, &zero);
    if (!initial)
        return 0;
    __builtin_memset(initial, 0, sizeof(*initial));
    initial->window_start_ns = now;
    bpf_map_update_elem(&failsafe_states, key, initial, BPF_NOEXIST);
    state = bpf_map_lookup_elem(&failsafe_states, key);
    lock_index = endpoint_lock_index(key);
    lock = bpf_map_lookup_elem(&state_locks, &lock_index);
    if (!state || !lock)
        return 0;
    bpf_spin_lock(&lock->lock);
    if (now - state->window_start_ns >= FILTER_ONE_SECOND_NS) {
        __u32 reason = 0;
        int high;
        int low;
        state->last_udp_pps = state->udp_packets;
        state->last_a2s_pps = state->a2s_packets;
        state->last_qconnect_pps = state->qconnect_packets;
        if (failsafe_above(state->last_udp_pps, cfg->failsafe_udp_enter_pps))
            reason |= FILTER_FAILSAFE_UDP;
        if (failsafe_above(state->last_a2s_pps, cfg->failsafe_a2s_enter_pps))
            reason |= FILTER_FAILSAFE_A2S;
        if (failsafe_above(state->last_qconnect_pps, cfg->failsafe_qconnect_enter_pps))
            reason |= FILTER_FAILSAFE_QCONNECT;
        high = reason != 0;
        low = failsafe_below(state->last_udp_pps, cfg->failsafe_udp_exit_pps) &&
              failsafe_below(state->last_a2s_pps, cfg->failsafe_a2s_exit_pps) &&
              failsafe_below(state->last_qconnect_pps, cfg->failsafe_qconnect_exit_pps);
        if (!state->active) {
            state->high_seconds = high ? state->high_seconds + 1 : 0;
            state->low_seconds = 0;
            if (state->high_seconds >= cfg->failsafe_enter_seconds) {
                state->active = 1;
                state->active_since_ns = now;
                state->reason = reason;
                state->high_seconds = 0;
                if (local_stats)
                    local_stats->values[FILTER_STAT_FAILSAFE_ACTIVATIONS]++;
            }
        } else {
            state->low_seconds = low ? state->low_seconds + 1 : 0;
            if (high)
                state->reason |= reason;
            if (state->low_seconds >= cfg->failsafe_exit_seconds) {
                state->active = 0;
                state->active_since_ns = 0;
                state->reason = 0;
                state->low_seconds = 0;
            }
        }
        state->window_start_ns = now;
        state->udp_packets = 0;
        state->a2s_packets = 0;
        state->qconnect_packets = 0;
    }
    state->udp_packets++;
    if (a2s) state->a2s_packets++;
    if (qconnect) state->qconnect_packets++;
    active = state->active;
    bpf_spin_unlock(&lock->lock);
    return active;
}

static __always_inline int cache_flag_for_type(__u8 type)
{
    if (type == FILTER_QUERY_INFO)
        return FILTER_ENDPOINT_CACHE_INFO;
    if (type == FILTER_QUERY_PLAYER)
        return FILTER_ENDPOINT_CACHE_PLAYER;
    if (type == FILTER_QUERY_RULES)
        return FILTER_ENDPOINT_CACHE_RULES;
    return 0;
}

static __always_inline int budget_allow(const struct filter_config *cfg,
                                         const struct filter_client_key *client,
                                         __u64 now, __u32 bytes)
{
    __u32 zero = 0;
    struct filter_budget_value *global = bpf_map_lookup_elem(&global_reply_budget, &zero);
    struct filter_budget_value initial = {.window_start_ns = now};
    struct filter_budget_value *source;
    struct filter_lock_value *lock;
    __u32 lock_index;
    __u64 old;
    int allowed = 1;

    if (!global)
        return 0;
    old = global->window_start_ns;
    if (now - old >= FILTER_ONE_SECOND_NS &&
        __sync_bool_compare_and_swap(&global->window_start_ns, old, now))
        __sync_lock_test_and_set(&global->bytes, 0);
    if (__sync_add_and_fetch(&global->bytes, bytes) > cfg->cache_global_bytes_per_sec)
        return 0;

    bpf_map_update_elem(&source_reply_budgets, client, &initial, BPF_NOEXIST);
    source = bpf_map_lookup_elem(&source_reply_budgets, client);
    lock_index = client_lock_index(client);
    lock = bpf_map_lookup_elem(&state_locks, &lock_index);
    if (!source || !lock)
        return 0;
    bpf_spin_lock(&lock->lock);
    if (now - source->window_start_ns >= FILTER_ONE_SECOND_NS) {
        source->window_start_ns = now;
        source->bytes = 0;
    }
    if (source->bytes + bytes > cfg->cache_source_bytes_per_sec)
        allowed = 0;
    else
        source->bytes += bytes;
    bpf_spin_unlock(&lock->lock);
    return allowed;
}

static __always_inline __u16 fold_checksum(__u64 sum)
{
    sum = (sum & 0xffffU) + (sum >> 16);
    sum = (sum & 0xffffU) + (sum >> 16);
    return (__u16)(~sum);
}

static __always_inline __u16 ipv4_checksum(struct iphdr *ip)
{
    __u16 *words = (__u16 *)ip;
    __u64 sum = 0;
    __u32 index;

#pragma clang loop unroll(full)
    for (index = 0; index < 10; ++index) {
        if (index != 5)
            sum += bpf_ntohs(words[index]);
    }
    return bpf_htons(fold_checksum(sum));
}

struct filter_checksum_loop_ctx {
    const __u8 *payload;
    const __u8 *data_end;
    __u32 payload_len;
    __u32 failed;
    __u64 sum;
};

static long filter_checksum_loop(__u32 word_index, void *opaque)
{
    struct filter_checksum_loop_ctx *ctx = opaque;
    const __u8 *cursor;
    __u32 index;
    __u16 word;

    /* bpf_loop supplies a valid 0..699 index. Masking first also gives older
     * LLVM BPF backends an explicit 32-bit bound for pointer arithmetic. */
    index = word_index & 0x3ffU;
    if (index >= (FILTER_MAX_CACHE_PAYLOAD + 1U) / 2U)
        return 1;
    index *= 2U;
    if (index >= ctx->payload_len)
        return 1;
    cursor = ctx->payload + index;
    if (cursor + 1 > ctx->data_end) {
        ctx->failed = 1;
        return 1;
    }
    word = (__u16)cursor[0] << 8;
    if (index + 1 < ctx->payload_len) {
        if (cursor + 2 > ctx->data_end) {
            ctx->failed = 1;
            return 1;
        }
        word |= cursor[1];
    }
    ctx->sum += word;
    return 0;
}

static __always_inline __u16 udp_checksum(struct iphdr *ip, struct udphdr *udp,
                                           __u8 *payload, __u32 payload_len,
                                           const void *data_end)
{
    struct filter_checksum_loop_ctx loop = {
        .payload = payload,
        .data_end = data_end,
        .payload_len = payload_len,
    };

    loop.sum += (__u16)(bpf_ntohl(ip->saddr) >> 16);
    loop.sum += (__u16)bpf_ntohl(ip->saddr);
    loop.sum += (__u16)(bpf_ntohl(ip->daddr) >> 16);
    loop.sum += (__u16)bpf_ntohl(ip->daddr);
    loop.sum += IPPROTO_UDP;
    loop.sum += bpf_ntohs(udp->len);
    loop.sum += bpf_ntohs(udp->source);
    loop.sum += bpf_ntohs(udp->dest);
    loop.sum += bpf_ntohs(udp->len);
    bpf_loop((FILTER_MAX_CACHE_PAYLOAD + 1U) / 2U, filter_checksum_loop, &loop, 0);
    return loop.failed ? 0 : bpf_htons(fold_checksum(loop.sum));
}

struct filter_copy_loop_ctx {
    __u8 *destination;
    const __u8 *source;
    const __u8 *data_end;
    __u32 length;
    __u32 failed;
};

static long filter_copy_loop(__u32 index, void *opaque)
{
    struct filter_copy_loop_ctx *ctx = opaque;

    /* The helper contract bounds index, while this explicit mask also makes
     * that bound visible to clang 19 generated pointer arithmetic. */
    index &= 0x7ffU;
    if (index >= FILTER_MAX_CACHE_PAYLOAD)
        return 1;
    if (index >= ctx->length)
        return 1;
    if (ctx->destination + index + 1 > ctx->data_end) {
        ctx->failed = 1;
        return 1;
    }
    ctx->destination[index] = ctx->source[index];
    return 0;
}

static __always_inline int tx_reply(struct xdp_md *ctx, __u32 l2_len,
                                     const struct filter_cache_key *cache_key,
                                     __u32 old_payload_len, __u32 response_len,
                                     __u32 challenge_token, int challenge_reply)
{
    int delta = (int)response_len - (int)old_payload_len;
    void *data;
    void *data_end;
    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    __u8 *payload;
    __u8 mac[ETH_ALEN];
    __be32 address;
    __be16 port;

    if (bpf_xdp_adjust_tail(ctx, delta) != 0)
        return XDP_PASS;
    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    eth = data;
    ip = data + l2_len;
    udp = (void *)ip + sizeof(*ip);
    payload = (void *)(udp + 1);
    if ((void *)(eth + 1) > data_end || (void *)(ip + 1) > data_end ||
        (void *)(udp + 1) > data_end || payload + response_len > (__u8 *)data_end)
        return XDP_ABORTED;

    if (challenge_reply) {
        if (response_len != 9)
            return XDP_ABORTED;
        payload[0] = 0xff;
        payload[1] = 0xff;
        payload[2] = 0xff;
        payload[3] = 0xff;
        payload[4] = 0x41;
        __builtin_memcpy(payload + 5, &challenge_token, sizeof(challenge_token));
    } else {
        struct filter_cache_value *cache = bpf_map_lookup_elem(&query_cache, cache_key);
        struct filter_copy_loop_ctx copy;
        if (!cache || cache->payload_len != response_len)
            return XDP_ABORTED;
        copy.destination = payload;
        copy.source = cache->payload;
        copy.data_end = data_end;
        copy.length = response_len;
        copy.failed = 0;
        bpf_loop(FILTER_MAX_CACHE_PAYLOAD, filter_copy_loop, &copy, 0);
        if (copy.failed)
            return XDP_ABORTED;
    }

    __builtin_memcpy(mac, eth->h_source, ETH_ALEN);
    __builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
    __builtin_memcpy(eth->h_dest, mac, ETH_ALEN);
    address = ip->saddr;
    ip->saddr = ip->daddr;
    ip->daddr = address;
    port = udp->source;
    udp->source = udp->dest;
    udp->dest = port;
    udp->len = bpf_htons((__u16)(sizeof(*udp) + response_len));
    udp->check = 0;
    ip->tot_len = bpf_htons((__u16)(sizeof(*ip) + sizeof(*udp) + response_len));
    ip->check = 0;
    ip->check = ipv4_checksum(ip);
    udp->check = udp_checksum(ip, udp, payload, response_len, data_end);
    if (udp->check == 0)
        udp->check = bpf_htons(0xffff);
    return XDP_TX;
}

struct filter_l4_ports {
    __be16 source;
    __be16 dest;
};

static __attribute__((noinline)) void capture_packet(struct xdp_md *ctx, struct iphdr *ip,
                                            void *l4, void *data_end,
                                            const struct filter_config *cfg)
{
    struct filter_l4_ports *ports = l4;
    struct filter_capture_event *event;
    __u32 total_len;
    __u32 ip_header_len;
    __u32 l4_len;
    __u32 l4_offset;

    if (!cfg->capture_enabled || (void *)(ports + 1) > data_end)
        return;
    if (bpf_ntohs(ports->source) != cfg->capture_port &&
        bpf_ntohs(ports->dest) != cfg->capture_port)
        return;

    event = bpf_ringbuf_reserve(&capture_events, sizeof(*event), 0);
    if (!event)
        return;
    __builtin_memset(event, 0, sizeof(*event));
    event->timestamp_ns = bpf_ktime_get_ns();
    event->ifindex = ctx->ingress_ifindex;
    event->src_addr = ip->saddr;
    event->dst_addr = ip->daddr;
    event->packet_len = (__u32)((long)data_end - (long)(void *)(long)ctx->data);
    event->src_port = bpf_ntohs(ports->source);
    event->dst_port = bpf_ntohs(ports->dest);
    event->protocol = ip->protocol;
    total_len = bpf_ntohs(ip->tot_len);
    ip_header_len = (__u32)ip->ihl * 4U;
    if (total_len < ip_header_len)
        goto submit_capture;
    l4_len = total_len - ip_header_len;
    if (l4_len > 0xffffU)
        l4_len = 0xffffU;
    event->l4_len = (__u16)l4_len;
    if (ip->protocol == IPPROTO_UDP && l4_len >= sizeof(struct udphdr))
        event->payload_len = (__u16)(l4_len - sizeof(struct udphdr));
    else if (ip->protocol == IPPROTO_TCP && l4_len >= sizeof(struct tcphdr)) {
        struct tcphdr *tcp = l4;
        __u32 tcp_header_len;
        if ((void *)(tcp + 1) <= data_end) {
            tcp_header_len = (__u32)tcp->doff * 4U;
            if (tcp_header_len >= sizeof(*tcp) && tcp_header_len <= l4_len)
                event->payload_len = (__u16)(l4_len - tcp_header_len);
        }
    }
    l4_offset = (__u32)((long)l4 - (long)(void *)(long)ctx->data);
#define FILTER_CAPTURE_FIXED(length) do { \
    if (l4_len >= (length)) { \
        if (bpf_xdp_load_bytes(ctx, l4_offset, event->packet_data, (length)) == 0) \
            event->captured_len = (length); \
        goto capture_copy_done; \
    } \
} while (0)
    FILTER_CAPTURE_FIXED(128);
    FILTER_CAPTURE_FIXED(112);
    FILTER_CAPTURE_FIXED(96);
    FILTER_CAPTURE_FIXED(80);
    FILTER_CAPTURE_FIXED(64);
    FILTER_CAPTURE_FIXED(48);
    FILTER_CAPTURE_FIXED(40);
    FILTER_CAPTURE_FIXED(32);
    FILTER_CAPTURE_FIXED(24);
    FILTER_CAPTURE_FIXED(20);
    FILTER_CAPTURE_FIXED(16);
    FILTER_CAPTURE_FIXED(12);
    FILTER_CAPTURE_FIXED(8);
    FILTER_CAPTURE_FIXED(4);
    FILTER_CAPTURE_FIXED(2);
    FILTER_CAPTURE_FIXED(1);
#undef FILTER_CAPTURE_FIXED
capture_copy_done:
    event->truncated = l4_len > event->captured_len;
submit_capture:
    bpf_ringbuf_submit(event, 0);
}

static __always_inline __u16 checksum_replace2(__u16 check, __u16 from, __u16 to)
{
    __u32 sum = (~check & 0xffffU) + (~from & 0xffffU) + to;
    sum = (sum & 0xffffU) + (sum >> 16);
    sum = (sum & 0xffffU) + (sum >> 16);
    return (__u16)~sum;
}

static __always_inline __u16 checksum_replace4(__u16 check, __u32 from, __u32 to)
{
    __u32 seed = ~check & 0xffffU;
    __s64 sum = bpf_csum_diff(&from, sizeof(from), &to, sizeof(to), seed);
    if (sum < 0)
        return 0;
    seed = (__u32)sum;
    seed = (seed & 0xffffU) + (seed >> 16);
    seed = (seed & 0xffffU) + (seed >> 16);
    return (__u16)~seed;
}

static __always_inline __u16 *l4_checksum(struct iphdr *ip, void *l4, void *data_end)
{
    if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = l4;
        if ((void *)(udp + 1) > data_end)
            return 0;
        return &udp->check;
    }
    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = l4;
        if ((void *)(tcp + 1) > data_end)
            return 0;
        return &tcp->check;
    }
    return 0;
}

static __always_inline __u64 forward_timeout_ns(const struct filter_config *cfg, __u8 protocol)
{
    __u32 seconds = protocol == IPPROTO_TCP ? cfg->forward_tcp_timeout_seconds :
                                               cfg->forward_udp_timeout_seconds;
    return (__u64)seconds * FILTER_ONE_SECOND_NS;
}

static __always_inline int forward_rewrite(struct xdp_md *ctx, struct ethhdr *eth,
                                            struct iphdr *ip, void *l4, void *data_end,
                                            __u32 new_src, __u32 new_dst,
                                            __u16 new_sport, __u16 new_dport,
                                            struct filter_stats *stats, int inbound)
{
    struct filter_l4_ports *ports = l4;
    struct bpf_fib_lookup fib = {};
    __u16 *check;
    __u16 old_sport;
    __u16 old_dport;
    __u32 old_src;
    __u32 old_dst;
    int result;

    if ((void *)(ports + 1) > data_end || ip->ihl != 5 || ip->ttl <= 1) {
        if (stats) stats->values[FILTER_STAT_FORWARD_INVALID_PACKETS]++;
        return XDP_DROP;
    }
    old_src = ip->saddr;
    old_dst = ip->daddr;
    old_sport = ports->source;
    old_dport = ports->dest;
    check = l4_checksum(ip, l4, data_end);
    if (!check) {
        if (stats) stats->values[FILTER_STAT_FORWARD_INVALID_PACKETS]++;
        return XDP_DROP;
    }

    fib.family = 2; /* AF_INET; avoid userspace socket headers in BPF. */
    fib.ifindex = ctx->ingress_ifindex;
    fib.tos = ip->tos;
    fib.l4_protocol = ip->protocol;
    fib.sport = bpf_htons(new_sport);
    fib.dport = bpf_htons(new_dport);
    fib.tot_len = bpf_ntohs(ip->tot_len);
    fib.ipv4_src = new_src;
    fib.ipv4_dst = new_dst;
    result = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
    if (result != BPF_FIB_LKUP_RET_SUCCESS) {
        if (stats) stats->values[FILTER_STAT_FORWARD_FIB_FAILURES]++;
        return XDP_DROP;
    }

    if (ip->protocol == IPPROTO_UDP) {
        /* IPv4 permits a zero UDP checksum; avoids pseudo-header endian pitfalls. */
        *check = 0;
    } else {
        *check = checksum_replace4(*check, old_src, new_src);
        *check = checksum_replace4(*check, old_dst, new_dst);
        *check = checksum_replace2(*check, old_sport, bpf_htons(new_sport));
        *check = checksum_replace2(*check, old_dport, bpf_htons(new_dport));
    }
    ip->saddr = new_src;
    ip->daddr = new_dst;
    ip->ttl--;
    ports->source = bpf_htons(new_sport);
    ports->dest = bpf_htons(new_dport);
    ip->check = 0;
    ip->check = ipv4_checksum(ip);
    __builtin_memcpy(eth->h_source, fib.smac, ETH_ALEN);
    __builtin_memcpy(eth->h_dest, fib.dmac, ETH_ALEN);
    if (stats) {
        __u64 bytes = (__u64)((long)data_end - (long)(void *)(long)ctx->data);
        if (inbound) {
            stats->values[FILTER_STAT_FORWARD_IN_PACKETS]++;
            stats->values[FILTER_STAT_FORWARD_IN_BYTES] += bytes;
        } else {
            stats->values[FILTER_STAT_FORWARD_OUT_PACKETS]++;
            stats->values[FILTER_STAT_FORWARD_OUT_BYTES] += bytes;
        }
    }
    return bpf_redirect(fib.ifindex, 0);
}

static __always_inline int forward_response(struct xdp_md *ctx, struct ethhdr *eth,
                                             struct iphdr *ip, void *l4, void *data_end,
                                             const struct filter_config *cfg, __u64 now,
                                             struct filter_stats *stats)
{
    struct filter_l4_ports *ports = l4;
    struct filter_forward_reverse_key key = {};
    struct filter_forward_reverse_value *value;
    __u64 timeout;
    if ((void *)(ports + 1) > data_end)
        return -1;
    key.bind_addr = ip->daddr;
    key.backend_addr = ip->saddr;
    key.translated_port = bpf_ntohs(ports->dest);
    key.backend_port = bpf_ntohs(ports->source);
    key.protocol = ip->protocol;
    value = bpf_map_lookup_elem(&forward_reverse, &key);
    if (!value)
        return -1;
    timeout = forward_timeout_ns(cfg, ip->protocol);
    if (value->generation != cfg->generation || now - value->last_seen_ns > timeout) {
        bpf_map_delete_elem(&forward_reverse, &key);
        return XDP_DROP;
    }
    value->last_seen_ns = now;
    return forward_rewrite(ctx, eth, ip, l4, data_end, key.bind_addr,
                           value->client_addr, value->bind_port, value->client_port,
                           stats, 0);
}

static __always_inline int forward_request(struct xdp_md *ctx, struct ethhdr *eth,
                                            struct iphdr *ip, void *l4, void *data_end,
                                            const struct filter_config *cfg,
                                            const struct filter_forward_rule_key *rule_key,
                                            const struct filter_forward_rule_value *rule,
                                            __u64 now, struct filter_stats *stats)
{
    struct filter_l4_ports *ports = l4;
    struct filter_forward_conn_key conn_key = {};
    struct filter_forward_conn_value *saved;
    struct filter_forward_conn_value conn = {};
    struct filter_forward_reverse_key reverse_key = {};
    struct filter_forward_reverse_value reverse = {};
    struct filter_forward_allocator *allocator;
    __u64 timeout = forward_timeout_ns(cfg, ip->protocol);
    __u32 bind_addr = rule_key->bind_addr ? rule_key->bind_addr : ip->daddr;
    __u32 span;
    __u32 attempt;

    if ((void *)(ports + 1) > data_end || rule->generation != cfg->generation)
        return XDP_DROP;
    conn_key.client_addr = ip->saddr;
    conn_key.bind_addr = bind_addr;
    conn_key.client_port = bpf_ntohs(ports->source);
    conn_key.bind_port = rule_key->bind_port;
    conn_key.protocol = ip->protocol;
    saved = bpf_map_lookup_elem(&forward_connections, &conn_key);
    if (saved && saved->generation == cfg->generation &&
        now - saved->last_seen_ns <= timeout) {
        saved->last_seen_ns = now;
        reverse_key.bind_addr = bind_addr;
        reverse_key.backend_addr = saved->backend_addr;
        reverse_key.translated_port = saved->translated_port;
        reverse_key.backend_port = saved->backend_port;
        reverse_key.protocol = ip->protocol;
        reverse.client_addr = conn_key.client_addr;
        reverse.client_port = conn_key.client_port;
        reverse.bind_port = conn_key.bind_port;
        reverse.generation = cfg->generation;
        reverse.last_seen_ns = now;
        bpf_map_update_elem(&forward_reverse, &reverse_key, &reverse, BPF_ANY);
        return forward_rewrite(ctx, eth, ip, l4, data_end, bind_addr,
                               saved->backend_addr, saved->translated_port,
                               saved->backend_port, stats, 1);
    }
    if (saved)
        bpf_map_delete_elem(&forward_connections, &conn_key);

    allocator = bpf_map_lookup_elem(&forward_allocators, rule_key);
    span = (__u32)cfg->forward_source_port_max - cfg->forward_source_port_min + 1U;
    if (!allocator || !span)
        goto allocation_failed;

#pragma clang loop unroll(disable)
    for (attempt = 0; attempt < 8; attempt++) {
        __u32 ticket;
        struct filter_forward_reverse_value *occupied;
        if (attempt >= cfg->forward_allocation_attempts)
            break;
        /*
         * LLVM 19's BPF backend correctly rejects using the return value of
         * legacy XADD. Increment atomically, then perform a distinct volatile
         * map-value load. BPF_NOEXIST below resolves callers that observe the
         * same cursor value concurrently.
         */
        __sync_fetch_and_add(&allocator->cursor, 1);
        ticket = *(volatile __u32 *)&allocator->cursor;
        conn.backend_addr = rule->backend_addr;
        conn.backend_port = rule->backend_port;
        conn.translated_port = (__u16)(cfg->forward_source_port_min + ticket % span);
        conn.generation = cfg->generation;
        conn.last_seen_ns = now;
        reverse_key.bind_addr = bind_addr;
        reverse_key.backend_addr = rule->backend_addr;
        reverse_key.translated_port = conn.translated_port;
        reverse_key.backend_port = rule->backend_port;
        reverse_key.protocol = ip->protocol;
        occupied = bpf_map_lookup_elem(&forward_reverse, &reverse_key);
        if (occupied && occupied->generation == cfg->generation &&
            now - occupied->last_seen_ns <= timeout)
            continue;
        if (occupied)
            bpf_map_delete_elem(&forward_reverse, &reverse_key);
        reverse.client_addr = conn_key.client_addr;
        reverse.client_port = conn_key.client_port;
        reverse.bind_port = conn_key.bind_port;
        reverse.generation = cfg->generation;
        reverse.last_seen_ns = now;
        if (bpf_map_update_elem(&forward_reverse, &reverse_key, &reverse, BPF_NOEXIST) != 0)
            continue;
        if (bpf_map_update_elem(&forward_connections, &conn_key, &conn, BPF_ANY) != 0) {
            bpf_map_delete_elem(&forward_reverse, &reverse_key);
            continue;
        }
        if (stats) stats->values[FILTER_STAT_FORWARD_NEW_CONNECTIONS]++;
        return forward_rewrite(ctx, eth, ip, l4, data_end, bind_addr,
                               rule->backend_addr, conn.translated_port,
                               rule->backend_port, stats, 1);
    }
allocation_failed:
    if (stats) stats->values[FILTER_STAT_FORWARD_ALLOC_FAILURES]++;
    return XDP_DROP;
}

static __always_inline int forward_or_pass(struct xdp_md *ctx, struct ethhdr *eth,
                                            struct iphdr *ip, void *l4, void *data_end,
                                            const struct filter_config *cfg, int has_rule,
                                            const struct filter_forward_rule_key *key,
                                            const struct filter_forward_rule_value *rule,
                                            __u64 now, struct filter_stats *stats)
{
    if (!has_rule)
        return pass_packet(stats);
    if (rule->dataplane == FILTER_FORWARD_TC_NAT)
        return pass_packet(stats);
    return forward_request(ctx, eth, ip, l4, data_end, cfg, key, rule, now, stats);
}

SEC("xdp")
int filter_entry(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    struct filter_config *cfg;
    struct filter_stats *stats;
    struct iphdr *ip;
    struct filter_l4_ports *ports;
    struct filter_cidr_key cidr = {.prefix_len = 32};
    struct filter_client_key client = {};
    __u32 zero = 0;
    __u32 l2_len = sizeof(*eth);
    __u32 header_len;
    __u32 total_len;
    __u32 l4_len;
    __u16 ether_type;
    __u16 frag_off;
    __u16 dst_port;
    __u8 *listed;

    stats = bpf_map_lookup_elem(&stats_map, &zero);
    cfg = bpf_map_lookup_elem(&config_map, &zero);
    if (stats) {
        stats->values[FILTER_STAT_RX_PACKETS]++;
        stats->values[FILTER_STAT_RX_BYTES] += (__u64)((long)data_end - (long)data);
    }
    if (!cfg || !cfg->enabled || cfg->version != FILTER_CONFIG_VERSION)
        goto core;
    if ((void *)(eth + 1) > data_end)
        goto core;
    ether_type = eth->h_proto;
    if (is_vlan(ether_type)) {
        struct filter_vlan_hdr *vlan = data + l2_len;
        if ((void *)(vlan + 1) > data_end) goto core;
        ether_type = vlan->encapsulated_proto;
        l2_len += sizeof(*vlan);
    }
    if (is_vlan(ether_type)) {
        struct filter_vlan_hdr *vlan = data + l2_len;
        if ((void *)(vlan + 1) > data_end) goto core;
        ether_type = vlan->encapsulated_proto;
        l2_len += sizeof(*vlan);
    }
    if (is_vlan(ether_type) || ether_type != bpf_htons(ETH_P_IP))
        goto core;
    ip = data + l2_len;
    if ((void *)(ip + 1) > data_end || ip->version != 4 || ip->ihl < 5)
        goto core;
    header_len = (__u32)ip->ihl * 4U;
    total_len = bpf_ntohs(ip->tot_len);
    asm volatile("%0 &= 0xffff" : "+r"(total_len));
    if (header_len > total_len || data + l2_len + header_len > data_end ||
        data + l2_len + total_len > data_end)
        goto core;
    frag_off = bpf_ntohs(ip->frag_off);
    if (frag_off & (FILTER_IP_OFFSET_MASK | FILTER_IP_MORE_FRAGMENTS))
        goto core;
    if (ip->protocol != IPPROTO_UDP && ip->protocol != IPPROTO_TCP)
        goto core;
    if (total_len < header_len + sizeof(*ports))
        goto core;
    ports = data + l2_len + header_len;
    barrier_var(ports);
    if ((void *)(ports + 1) > data_end)
        goto core;
    dst_port = bpf_ntohs(ports->dest);
    cidr.addr = ip->saddr;
    if (cfg->has_whitelist && bpf_map_lookup_elem(&whitelist_v4, &cidr))
        goto core;
    client.src_addr = ip->saddr;
    client.dst_addr = ip->daddr;
    client.dst_port = dst_port;
    if (client_is_banned(&client, bpf_ktime_get_ns()))
        return drop_packet(stats, FILTER_STAT_DROP_BANNED);
    if (cfg->has_blacklist && bpf_map_lookup_elem(&blacklist_v4, &cidr))
        return drop_packet(stats, FILTER_STAT_DROP_BLACKLIST);
    if (cfg->geoip_enabled) {
        listed = bpf_map_lookup_elem(&geoip_v4, &cidr);
        if ((cfg->geoip_mode == FILTER_GEOIP_BLACKLIST && listed) ||
            (cfg->geoip_mode == FILTER_GEOIP_WHITELIST && !listed))
            return drop_packet(stats, FILTER_STAT_DROP_GEOIP);
    }
    if (is_protected_port(cfg, dst_port) && cfg->port_rate_enabled) {
        int port_rate_result = evaluate_port_rate(cfg, ip->saddr, ip->daddr, dst_port,
                                                   bpf_ktime_get_ns(), stats);
        if (port_rate_result >= 0)
            return port_rate_result;
    }
    if (!cfg->dpi_enabled)
        goto core;
    if (!is_protected_port(cfg, dst_port))
        goto core;
    l4_len = total_len - header_len;
    if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)ports;
        __u32 udp_len;
        if ((void *)(udp + 1) > data_end) goto core;
        udp_len = bpf_ntohs(udp->len);
        asm volatile("%0 &= 0xffff" : "+r"(udp_len));
        if (udp_len < sizeof(*udp) || udp_len > l4_len) goto core;
        l4_len = udp_len;
    }
    {
        struct filter_dpi_eval_ctx dpi_ctx = {
            .cfg = cfg, .stats = stats, .xdp = ctx, .now = bpf_ktime_get_ns(),
            .l4_offset = (__u32)((long)(void *)ports - (long)data),
            .l4_len = l4_len, .src_addr = ip->saddr, .dst_addr = ip->daddr,
            .dst_port = dst_port, .protocol = ip->protocol,
        };
        int result = evaluate_dpi(&dpi_ctx);
        if (result >= 0)
            return result;
    }
core:
    bpf_tail_call(ctx, &core_programs, 0);
    return XDP_PASS;
}

SEC("xdp")
int filter_xdp(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    struct filter_stats *stats;
    struct filter_config *cfg;
    struct iphdr *ip;
    struct udphdr *udp;
    void *forward_l4 = 0;
    struct filter_forward_rule_key forward_key = {};
    struct filter_forward_rule_value forward_value = {};
    struct filter_forward_rule_value *forward_rule;
    struct filter_client_key client_key = {};
    struct filter_endpoint_key endpoint_key = {};
    struct filter_cidr_key cidr_key = {};
    struct filter_client_state *initial;
    struct filter_client_state *state;
    struct filter_lock_value *state_lock;
    struct filter_ban_entry *unused_ban;
    __u32 zero = 0;
    __u32 lock_index;
    __u64 now;
    __u64 frame_len;
    __u64 packet_count;
    __u64 byte_count;
    __u64 large_count;
    __u64 total_len;
    __u64 header_len;
    __u32 udp_length;
    __u32 payload_len;
    __u32 request_challenge = 0;
    __u16 protocol;
    __u16 dst_port;
    __u16 frag_off;
    __u32 l2_len;
    __u8 *payload;
    __u8 *payload_end;
    __u8 *listed;
    __u8 query_type;
    __u8 cache_eligible;
    int a2s;
    int qconnect;
    int adaptive_active;
    int gate_allowed = 0;
    int baseline_violation = 0;
    int has_forward_rule = 0;
    int violation_reason = -1;
    __u32 ban_seconds = 0;
    __u32 ban_reason = 0;

    (void)unused_ban;
    stats = bpf_map_lookup_elem(&stats_map, &zero);
    cfg = bpf_map_lookup_elem(&config_map, &zero);
    if (!cfg || !cfg->enabled || cfg->version != FILTER_CONFIG_VERSION)
        return pass_packet(stats);
    if ((void *)(eth + 1) > data_end)
        return malformed_packet(stats, 0);

    protocol = eth->h_proto;
    l2_len = sizeof(*eth);
    if (is_vlan(protocol)) {
        struct filter_vlan_hdr *vlan = data + l2_len;
        if ((void *)(vlan + 1) > data_end)
            return malformed_packet(stats, 0);
        protocol = vlan->encapsulated_proto;
        l2_len += sizeof(*vlan);
    }
    if (is_vlan(protocol)) {
        struct filter_vlan_hdr *vlan = data + l2_len;
        if ((void *)(vlan + 1) > data_end)
            return malformed_packet(stats, 0);
        protocol = vlan->encapsulated_proto;
        l2_len += sizeof(*vlan);
    }
    if (is_vlan(protocol))
        return malformed_packet(stats, 1);
    if (protocol != bpf_htons(ETH_P_IP))
        return pass_packet(stats);
    if (stats)
        stats->values[FILTER_STAT_IPV4_PACKETS]++;

    ip = data + l2_len;
    if ((void *)(ip + 1) > data_end || ip->version != 4 || ip->ihl < 5)
        return malformed_packet(stats, 0);
    header_len = (__u64)ip->ihl * 4U;
    total_len = bpf_ntohs(ip->tot_len);
    /* Linux 6.12's verifier may lose the 16-bit range after BPF_END. Emit an
     * explicit mask so packet pointer arithmetic remains bounded there too. */
    asm volatile("%0 &= 0xffff" : "+r"(total_len));
    if (header_len > total_len || data + l2_len + header_len > data_end ||
        data + l2_len + total_len > data_end)
        return malformed_packet(stats, 0);

    now = bpf_ktime_get_ns();
    frag_off = bpf_ntohs(ip->frag_off);
    if ((cfg->forwarding_enabled || cfg->capture_enabled) && ip->ihl == 5 &&
        !(frag_off & (FILTER_IP_OFFSET_MASK | FILTER_IP_MORE_FRAGMENTS)) &&
        (ip->protocol == IPPROTO_UDP || ip->protocol == IPPROTO_TCP)) {
        struct filter_l4_ports *ports;
        int reverse_result;
        if (total_len < header_len + sizeof(*ports))
            return malformed_packet(stats, 0);
        forward_l4 = data + l2_len + sizeof(struct iphdr);
        ports = forward_l4;
        if ((void *)(ports + 1) > data_end)
            return malformed_packet(stats, 0);
        capture_packet(ctx, ip, forward_l4, data_end, cfg);
        if (cfg->forwarding_enabled) {
            reverse_result = forward_response(ctx, eth, ip, forward_l4, data_end, cfg, now, stats);
            if (reverse_result >= 0)
                return reverse_result;
            forward_key.bind_addr = ip->daddr;
            forward_key.bind_port = bpf_ntohs(ports->dest);
            forward_key.protocol = ip->protocol;
            forward_rule = bpf_map_lookup_elem(&forward_rules, &forward_key);
            if (!forward_rule) {
                forward_key.bind_addr = 0;
                forward_rule = bpf_map_lookup_elem(&forward_rules, &forward_key);
            }
            if (forward_rule && forward_rule->generation == cfg->generation) {
                forward_value = *forward_rule;
                has_forward_rule = 1;
            }
        }
    }

    cidr_key.prefix_len = 32;
    cidr_key.addr = ip->saddr;
    if (cfg->has_whitelist) {
        listed = bpf_map_lookup_elem(&whitelist_v4, &cidr_key);
        if (listed) {
            if (stats)
                stats->values[FILTER_STAT_WHITELIST_PASSES]++;
            return forward_or_pass(ctx, eth, ip, forward_l4, data_end, cfg,
                                   has_forward_rule, &forward_key, &forward_value, now, stats);
        }
    }
    if (ip->protocol == IPPROTO_TCP && forward_l4) {
        struct filter_l4_ports *ports = forward_l4;
        struct filter_client_key tcp_client = {
            .src_addr = ip->saddr,
            .dst_addr = ip->daddr,
            .dst_port = bpf_ntohs(ports->dest),
        };
        int protected_tcp = is_protected_port(cfg, tcp_client.dst_port) || has_forward_rule;
        if (!protected_tcp)
            return forward_or_pass(ctx, eth, ip, forward_l4, data_end, cfg,
                                   has_forward_rule, &forward_key, &forward_value, now, stats);
        if (cfg->has_blacklist && bpf_map_lookup_elem(&blacklist_v4, &cidr_key))
            return drop_packet(stats, FILTER_STAT_DROP_BLACKLIST);
        if (client_is_banned(&tcp_client, now))
            return drop_packet(stats, FILTER_STAT_DROP_BANNED);
        return forward_or_pass(ctx, eth, ip, forward_l4, data_end, cfg,
                               has_forward_rule, &forward_key, &forward_value, now, stats);
    }
    if (ip->protocol != IPPROTO_UDP)
        return pass_packet(stats);
    if (stats)
        stats->values[FILTER_STAT_UDP_PACKETS]++;

    /* now and fragment flags were captured before reverse-NAT lookup. */
    if (frag_off & FILTER_IP_OFFSET_MASK) {
        struct filter_fragment_key fragment_key = {
            .src_addr = ip->saddr,
            .dst_addr = ip->daddr,
            .identification = ip->id,
            .protocol = ip->protocol,
        };
        struct filter_fragment_value *fragment =
            bpf_map_lookup_elem(&protected_fragments, &fragment_key);
        if (fragment && fragment->expires_ns > now)
            return drop_packet(stats, FILTER_STAT_DROP_IPV4_FRAGMENT);
        if (fragment)
            bpf_map_delete_elem(&protected_fragments, &fragment_key);
        if (cfg->drop_ipv4_fragments)
            return drop_packet(stats, FILTER_STAT_DROP_IPV4_FRAGMENT);
        return pass_packet(stats);
    }

    if (total_len < header_len + sizeof(*udp))
        return malformed_packet(stats, 0);
    udp = data + l2_len + header_len;
    barrier_var(udp);
    if ((void *)(udp + 1) > data_end)
        return malformed_packet(stats, 0);
    dst_port = bpf_ntohs(udp->dest);

    if (frag_off & FILTER_IP_MORE_FRAGMENTS) {
        if (is_protected_port(cfg, dst_port)) {
            struct filter_fragment_key fragment_key = {
                .src_addr = ip->saddr,
                .dst_addr = ip->daddr,
                .identification = ip->id,
                .protocol = ip->protocol,
            };
            struct filter_fragment_value fragment = {
                .expires_ns = now + FILTER_FRAGMENT_TTL_NS,
                .dst_port = dst_port,
            };
            bpf_map_update_elem(&protected_fragments, &fragment_key, &fragment, BPF_ANY);
            return drop_packet(stats, FILTER_STAT_DROP_IPV4_FRAGMENT);
        }
        if (cfg->drop_ipv4_fragments)
            return drop_packet(stats, FILTER_STAT_DROP_IPV4_FRAGMENT);
        return pass_packet(stats);
    }

    if (!is_protected_port(cfg, dst_port))
        return forward_or_pass(ctx, eth, ip, forward_l4, data_end, cfg,
                               has_forward_rule, &forward_key, &forward_value, now, stats);
    if (stats)
        stats->values[FILTER_STAT_PROTECTED_PACKETS]++;

    udp_length = bpf_ntohs(udp->len);
    /* Keep the UDP length bounded on Linux 6.12 for the packet-end check and
     * the payload pointer derived from it. */
    asm volatile("%0 &= 0xffff" : "+r"(udp_length));
    if (udp_length < sizeof(*udp) || udp_length > total_len - header_len ||
        (void *)udp + udp_length > data_end)
        return malformed_packet(stats, 1);
    payload = (void *)(udp + 1);
    payload_len = udp_length - sizeof(*udp);
    barrier_var(payload);
    payload_end = payload + payload_len;
    if (payload_end > (__u8 *)data_end)
        return malformed_packet(stats, 1);

    if (cfg->has_blacklist) {
        listed = bpf_map_lookup_elem(&blacklist_v4, &cidr_key);
        if (listed)
            return drop_packet(stats, FILTER_STAT_DROP_BLACKLIST);
    }
    if (cfg->whitelist_only)
        return drop_packet(stats, FILTER_STAT_DROP_WHITELIST_ONLY);
    if (cfg->drop_all_udp)
        return drop_packet(stats, FILTER_STAT_DROP_ALL_UDP);

    scoped_client_key(cfg, ip->saddr, ip->daddr, dst_port, &client_key);
    scoped_endpoint_key(cfg, ip->daddr, dst_port, &endpoint_key);
    if (client_is_banned(&client_key, now))
        return drop_packet(stats, FILTER_STAT_DROP_BANNED);
    a2s = classify_a2s(payload, (__u8 *)data_end, payload_len, &query_type,
                       &cache_eligible, &request_challenge);
    qconnect = a2s ? 0 : is_qconnect(cfg, payload, (__u8 *)data_end, payload_len);
    observe_overview(cfg, ip->saddr, now, a2s, qconnect);
    if (cfg->qconnect_default_deny || (cfg->qconnect_enabled && qconnect))
        gate_allowed = qconnect_access_allowed(ip->saddr, now, stats);
    if (cfg->qconnect_default_deny && !gate_allowed && !qconnect)
        return drop_packet(stats, FILTER_STAT_DROP_QCONNECT_DEFAULT_DENY);
    adaptive_active = observe_adaptive(cfg, &endpoint_key, now, a2s, qconnect, 0, stats);

    initial = bpf_map_lookup_elem(&client_state_scratch, &zero);
    if (!initial)
        return drop_packet(stats, FILTER_STAT_DROP_PACKET_RATE);
    __builtin_memset(initial, 0, sizeof(*initial));
    initial->traffic_window_ns = now;
    initial->a2s_window_ns = now;
    initial->qconnect_gate_window_ns = now;
    initial->qconnect_flood_window_ns = now;
    bpf_map_update_elem(&client_states, &client_key, initial, BPF_NOEXIST);
    state = bpf_map_lookup_elem(&client_states, &client_key);
    lock_index = client_lock_index(&client_key);
    state_lock = bpf_map_lookup_elem(&state_locks, &lock_index);
    if (!state || !state_lock) {
        if (qconnect && cfg->qconnect_enabled && !gate_allowed)
            return drop_packet(stats, FILTER_STAT_DROP_QCONNECT_GATE);
        if (cfg->cache_only && a2s)
            return drop_packet(stats, FILTER_STAT_DROP_CACHE_ONLY);
        return tail_post_or_pass(ctx, stats);
    }

    frame_len = (__u64)((long)data_end - (long)data);
    packet_count = 0;
    byte_count = 0;
    large_count = 0;
    bpf_spin_lock(&state_lock->lock);
    if (now - state->traffic_window_ns >= FILTER_ONE_SECOND_NS) {
        state->traffic_window_ns = now;
        state->packets = 0;
        state->bytes = 0;
        state->large_packets = 0;
    }
    packet_count = ++state->packets;
    state->bytes += frame_len;
    byte_count = state->bytes;
    if (cfg->large_packet_bytes && payload_len >= cfg->large_packet_bytes)
        large_count = ++state->large_packets;

    if (cfg->max_packets_per_sec && packet_count > cfg->max_packets_per_sec) {
        violation_reason = FILTER_STAT_DROP_PACKET_RATE;
        ban_seconds = cfg->rate_ban_seconds;
        ban_reason = FILTER_BAN_PACKET_RATE;
        baseline_violation = 1;
    } else if (cfg->max_bytes_per_sec && byte_count > cfg->max_bytes_per_sec) {
        violation_reason = FILTER_STAT_DROP_BYTE_RATE;
        ban_seconds = cfg->rate_ban_seconds;
        ban_reason = FILTER_BAN_BYTE_RATE;
        baseline_violation = 1;
    } else if (cfg->max_large_packets_per_sec &&
               large_count > cfg->max_large_packets_per_sec) {
        violation_reason = FILTER_STAT_DROP_LARGE_PACKET_RATE;
        ban_seconds = cfg->rate_ban_seconds;
        ban_reason = FILTER_BAN_LARGE_PACKET_RATE;
        baseline_violation = 1;
    }

    if (a2s && (cfg->a2s_enabled || adaptive_active) && violation_reason < 0) {
        __u32 effective_limit = cfg->a2s_per_ip_pps;
        if (now - state->a2s_window_ns >= FILTER_ONE_SECOND_NS) {
            state->a2s_window_ns = now;
            state->a2s_packets = 0;
        }
        state->a2s_packets++;
        if (adaptive_active && cfg->adaptive_a2s_per_ip_pps &&
            (!effective_limit || cfg->adaptive_a2s_per_ip_pps < effective_limit))
            effective_limit = cfg->adaptive_a2s_per_ip_pps;
        if (effective_limit && state->a2s_packets > effective_limit) {
            violation_reason = FILTER_STAT_DROP_A2S_IP_RATE;
            if (cfg->a2s_per_ip_pps && state->a2s_packets > cfg->a2s_per_ip_pps) {
                ban_seconds = cfg->a2s_ban_seconds;
                ban_reason = FILTER_BAN_A2S_RATE;
                baseline_violation = 1;
            }
        }
    }

    if (adaptive_active && !state->adaptive_active_seen) {
        state->adaptive_active_seen = 1;
        state->qconnect_gate_window_ns = now;
        state->qconnect_gate_attempts = 0;
    } else if (!adaptive_active) {
        state->adaptive_active_seen = 0;
    }

    if (qconnect && (cfg->qconnect_enabled || adaptive_active) && violation_reason < 0) {
        __u32 gate_attempts = cfg->qconnect_attempts;
        __u64 gate_min_ns = (__u64)cfg->qconnect_delay_min_ms * 1000000ULL;
        __u64 gate_max_ns = (__u64)cfg->qconnect_gate_window_ms * 1000000ULL;
        __u64 flood_window_ns = (__u64)cfg->qconnect_flood_window_ms * 1000000ULL;
        if (adaptive_active && cfg->adaptive_qconnect_attempts > gate_attempts)
            gate_attempts = cfg->adaptive_qconnect_attempts;
        if (!gate_allowed) {
            __u64 delay_ns = now - state->qconnect_gate_window_ns;
            int delay_violation = -1;
            if (state->qconnect_gate_attempts && delay_ns <= gate_min_ns) {
                state->qconnect_gate_attempts = 0;
                delay_violation = FILTER_STAT_DROP_QCONNECT_TOO_FAST;
            } else if (state->qconnect_gate_attempts && delay_ns >= gate_max_ns) {
                state->qconnect_gate_attempts = 0;
                delay_violation = FILTER_STAT_DROP_QCONNECT_TOO_SLOW;
            }
            state->qconnect_gate_window_ns = now;
            state->qconnect_gate_attempts++;
            if (gate_attempts && state->qconnect_gate_attempts <= gate_attempts)
                violation_reason = delay_violation >= 0 ? delay_violation :
                                                        FILTER_STAT_DROP_QCONNECT_GATE;
        }

        if (!flood_window_ns || now - state->qconnect_flood_window_ns >= flood_window_ns) {
            state->qconnect_flood_window_ns = now;
            state->qconnect_flood_packets = 0;
        }
        state->qconnect_flood_packets++;
        if (cfg->qconnect_flood_pps &&
            state->qconnect_flood_packets > cfg->qconnect_flood_pps) {
            violation_reason = FILTER_STAT_DROP_QCONNECT_RATE;
            ban_seconds = cfg->qconnect_ban_seconds;
            ban_reason = FILTER_BAN_QCONNECT_RATE;
            baseline_violation = 1;
        }
    }
    bpf_spin_unlock(&state_lock->lock);

    if (stats && cfg->large_packet_bytes && payload_len >= cfg->large_packet_bytes)
        stats->values[FILTER_STAT_LARGE_PACKETS]++;
    if (a2s && stats)
        stats->values[FILTER_STAT_A2S_PACKETS]++;
    if (qconnect && stats)
        stats->values[FILTER_STAT_QCONNECT_PACKETS]++;

    if (a2s && cfg->a2s_enabled && cfg->a2s_global_pps && violation_reason < 0 &&
        update_global_a2s_rate(&endpoint_key, now, cfg->a2s_global_pps) > cfg->a2s_global_pps)
        violation_reason = FILTER_STAT_DROP_A2S_GLOBAL_RATE;

    if (baseline_violation)
        observe_adaptive(cfg, &endpoint_key, now, 0, 0, 1, stats);
    if (violation_reason >= 0) {
        ban_client(&client_key, now, ban_seconds, ban_reason, stats);
        return drop_packet(stats, (enum filter_stat_id)violation_reason);
    }

    if (qconnect && cfg->qconnect_enabled) {
        grant_qconnect_access(ip->saddr, now, cfg, stats);
    }
    return tail_post_or_pass(ctx, stats);
}

SEC("xdp")
int filter_post(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    struct filter_config *cfg;
    struct filter_stats *stats;
    struct iphdr *ip;
    struct udphdr *udp;
    struct filter_endpoint_key endpoint_key = {};
    __u32 zero = 0;
    __u32 l2_len = sizeof(*eth);
    __u32 header_len;
    __u32 total_len;
    __u32 udp_length;
    __u32 payload_len;
    __u32 request_challenge = 0;
    __u16 protocol;
    __u8 *payload;
    __u8 query_type;
    __u8 cache_eligible;
    __u8 current_trust = 0;
    int a2s;
    int qconnect;
    int failsafe_active;
    __u64 now;

    stats = bpf_map_lookup_elem(&stats_map, &zero);
    cfg = bpf_map_lookup_elem(&config_map, &zero);
    if (!cfg || !cfg->enabled || cfg->version != FILTER_CONFIG_VERSION)
        return pass_packet(stats);
    if ((void *)(eth + 1) > data_end)
        return pass_packet(stats);
    protocol = eth->h_proto;
    if (is_vlan(protocol)) {
        struct filter_vlan_hdr *vlan = data + l2_len;
        if ((void *)(vlan + 1) > data_end)
            return pass_packet(stats);
        protocol = vlan->encapsulated_proto;
        l2_len += sizeof(*vlan);
    }
    if (is_vlan(protocol)) {
        struct filter_vlan_hdr *vlan = data + l2_len;
        if ((void *)(vlan + 1) > data_end)
            return pass_packet(stats);
        protocol = vlan->encapsulated_proto;
        l2_len += sizeof(*vlan);
    }
    if (protocol != bpf_htons(ETH_P_IP))
        return pass_packet(stats);
    ip = data + l2_len;
    if ((void *)(ip + 1) > data_end || ip->version != 4 || ip->ihl < 5 ||
        ip->protocol != IPPROTO_UDP)
        return pass_packet(stats);
    header_len = (__u32)ip->ihl * 4U;
    total_len = bpf_ntohs(ip->tot_len);
    asm volatile("%0 &= 0xffff" : "+r"(total_len));
    if (header_len > total_len || data + l2_len + header_len > data_end ||
        data + l2_len + total_len > data_end || total_len < header_len + sizeof(*udp))
        return pass_packet(stats);
    udp = data + l2_len + header_len;
    barrier_var(udp);
    if ((void *)(udp + 1) > data_end)
        return pass_packet(stats);
    udp_length = bpf_ntohs(udp->len);
    asm volatile("%0 &= 0xffff" : "+r"(udp_length));
    if (udp_length < sizeof(*udp) || udp_length > total_len - header_len ||
        (void *)udp + udp_length > data_end)
        return pass_packet(stats);
    payload = (void *)(udp + 1);
    payload_len = udp_length - sizeof(*udp);
    barrier_var(payload);
    if (payload + payload_len > (__u8 *)data_end)
        return pass_packet(stats);

    now = bpf_ktime_get_ns();
    endpoint_key.addr = ip->daddr;
    endpoint_key.port = bpf_ntohs(udp->dest);
    a2s = classify_a2s(payload, (__u8 *)data_end, payload_len, &query_type,
                       &cache_eligible, &request_challenge);
    qconnect = a2s ? 0 : is_qconnect(cfg, payload, (__u8 *)data_end, payload_len);

    if (cfg->trust_mode_enabled) {
        if (a2s)
            raise_trust(cfg, ip->saddr, 1, now, stats);
        current_trust = trust_level(ip->saddr, now);
        /* Evaluate the marker against trust held before this packet. A packet
         * that completes QConnect admission below can only become level 2. */
        if (current_trust >= 2 &&
            contains_steamid(ctx, (__u32)((long)payload - (long)data), payload_len)) {
            raise_trust(cfg, ip->saddr, 3, now, stats);
            current_trust = 3;
        }
        if (qconnect && cfg->qconnect_enabled) {
            raise_trust(cfg, ip->saddr, 2, now, stats);
            current_trust = trust_level(ip->saddr, now);
        }
    }

    failsafe_active = observe_failsafe(cfg, &endpoint_key, now, a2s, qconnect);
    if (failsafe_active) {
        if (!cfg->trust_mode_enabled || current_trust < 3)
            return drop_packet(stats, FILTER_STAT_DROP_FAILSAFE);
    } else if (cfg->trust_mode_enabled && current_trust < cfg->normal_required_trust) {
        return drop_packet(stats, FILTER_STAT_DROP_TRUST_LEVEL);
    }
    return tail_cache_or_pass(ctx, stats);
}

SEC("xdp")
int filter_cache(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    struct filter_config *cfg;
    struct filter_stats *stats;
    struct iphdr *ip;
    struct udphdr *udp;
    struct filter_forward_rule_key forward_key = {};
    struct filter_forward_rule_value forward_value = {};
    struct filter_forward_rule_value *forward_rule;
    struct filter_client_key client_key = {};
    struct filter_endpoint_key endpoint_key = {};
    struct filter_endpoint_key adaptive_key = {};
    __u32 zero = 0;
    __u32 l2_len = sizeof(*eth);
    __u32 header_len;
    __u32 total_len;
    __u32 udp_length;
    __u32 payload_len;
    __u32 request_challenge = 0;
    __u16 protocol;
    __u8 *payload;
    __u8 query_type;
    __u8 cache_eligible;
    int a2s;
    int adaptive_active;
    int has_forward_rule = 0;
    __u64 now;

    stats = bpf_map_lookup_elem(&stats_map, &zero);
    cfg = bpf_map_lookup_elem(&config_map, &zero);
    if (!cfg || !cfg->enabled || cfg->version != FILTER_CONFIG_VERSION)
        return pass_packet(stats);
    if ((void *)(eth + 1) > data_end)
        return pass_packet(stats);
    protocol = eth->h_proto;
    if (is_vlan(protocol)) {
        struct filter_vlan_hdr *vlan = data + l2_len;
        if ((void *)(vlan + 1) > data_end)
            return pass_packet(stats);
        protocol = vlan->encapsulated_proto;
        l2_len += sizeof(*vlan);
    }
    if (is_vlan(protocol)) {
        struct filter_vlan_hdr *vlan = data + l2_len;
        if ((void *)(vlan + 1) > data_end)
            return pass_packet(stats);
        protocol = vlan->encapsulated_proto;
        l2_len += sizeof(*vlan);
    }
    if (protocol != bpf_htons(ETH_P_IP))
        return pass_packet(stats);
    ip = data + l2_len;
    if ((void *)(ip + 1) > data_end || ip->version != 4 || ip->ihl < 5 ||
        ip->protocol != IPPROTO_UDP)
        return pass_packet(stats);
    header_len = (__u32)ip->ihl * 4U;
    total_len = bpf_ntohs(ip->tot_len);
    asm volatile("%0 &= 0xffff" : "+r"(total_len));
    if (header_len > total_len || data + l2_len + header_len > data_end ||
        data + l2_len + total_len > data_end || total_len < header_len + sizeof(*udp))
        return pass_packet(stats);
    udp = data + l2_len + header_len;
    barrier_var(udp);
    if ((void *)(udp + 1) > data_end)
        return pass_packet(stats);
    udp_length = bpf_ntohs(udp->len);
    asm volatile("%0 &= 0xffff" : "+r"(udp_length));
    if (udp_length < sizeof(*udp) || udp_length > total_len - header_len ||
        (void *)udp + udp_length > data_end)
        return pass_packet(stats);
    payload = (void *)(udp + 1);
    payload_len = udp_length - sizeof(*udp);
    barrier_var(payload);
    if (payload + payload_len > (__u8 *)data_end)
        return pass_packet(stats);

    now = bpf_ktime_get_ns();
    client_key.src_addr = ip->saddr;
    client_key.dst_addr = ip->daddr;
    client_key.dst_port = bpf_ntohs(udp->dest);
    endpoint_key.addr = ip->daddr;
    endpoint_key.port = client_key.dst_port;
    scoped_endpoint_key(cfg, ip->daddr, client_key.dst_port, &adaptive_key);
    forward_key.bind_addr = ip->daddr;
    forward_key.bind_port = client_key.dst_port;
    forward_key.protocol = IPPROTO_UDP;
    if (cfg->forwarding_enabled) {
        forward_rule = bpf_map_lookup_elem(&forward_rules, &forward_key);
        if (!forward_rule) {
            forward_key.bind_addr = 0;
            forward_rule = bpf_map_lookup_elem(&forward_rules, &forward_key);
        }
        if (forward_rule && forward_rule->generation == cfg->generation) {
            forward_value = *forward_rule;
            has_forward_rule = 1;
        }
    }

    a2s = classify_a2s(payload, (__u8 *)data_end, payload_len, &query_type,
                       &cache_eligible, &request_challenge);
    adaptive_active = adaptive_is_active(cfg, &adaptive_key, now);

    if (!cfg->query_cache_enabled || !a2s)
        return forward_or_pass(ctx, eth, ip, udp, data_end, cfg,
                               has_forward_rule, &forward_key, &forward_value, now, stats);
    if (!cache_eligible) {
        if (stats)
            stats->values[FILTER_STAT_CACHE_BYPASS_INELIGIBLE]++;
        if (cfg->cache_only)
            return drop_packet(stats, FILTER_STAT_DROP_CACHE_ONLY);
        return forward_or_pass(ctx, eth, ip, udp, data_end, cfg,
                               has_forward_rule, &forward_key, &forward_value, now, stats);
    }
    {
        struct filter_endpoint_value *endpoint = bpf_map_lookup_elem(&endpoints, &endpoint_key);
        struct filter_cache_key cache_key = {
            .frontend_addr = endpoint_key.addr,
            .frontend_port = endpoint_key.port,
            .query_type = query_type,
        };
        struct filter_cache_value *cache;
        int required_flag = cache_flag_for_type(query_type);
        int require_challenge;

        if (!endpoint || endpoint->generation != cfg->generation ||
            !(endpoint->flags & required_flag)) {
            if (stats)
                stats->values[FILTER_STAT_CACHE_BYPASS_NO_ENDPOINT]++;
            if (cfg->cache_only)
                return drop_packet(stats, FILTER_STAT_DROP_CACHE_ONLY);
            return forward_or_pass(ctx, eth, ip, udp, data_end, cfg,
                                   has_forward_rule, &forward_key, &forward_value, now, stats);
        }
        cache = bpf_map_lookup_elem(&query_cache, &cache_key);
        if (!cache || cache->generation != cfg->generation) {
            if (stats)
                stats->values[FILTER_STAT_CACHE_MISSES]++;
            if (cfg->cache_only)
                return drop_packet(stats, FILTER_STAT_DROP_CACHE_ONLY);
            return forward_or_pass(ctx, eth, ip, udp, data_end, cfg,
                                   has_forward_rule, &forward_key, &forward_value, now, stats);
        }
        if (cache->hard_expiry_ns <= now || cache->payload_len == 0 ||
            cache->payload_len > FILTER_MAX_CACHE_PAYLOAD) {
            if (stats)
                stats->values[FILTER_STAT_CACHE_EXPIRED]++;
            bpf_map_delete_elem(&query_cache, &cache_key);
            if (cfg->cache_only)
                return drop_packet(stats, FILTER_STAT_DROP_CACHE_ONLY);
            return forward_or_pass(ctx, eth, ip, udp, data_end, cfg,
                                   has_forward_rule, &forward_key, &forward_value, now, stats);
        }
        if (!cfg->cache_tx_enabled || ip->ihl != 5) {
            if (stats)
                stats->values[FILTER_STAT_CACHE_BYPASS_TX_DISABLED]++;
            if (cfg->cache_only)
                return drop_packet(stats, FILTER_STAT_DROP_CACHE_ONLY);
            return forward_or_pass(ctx, eth, ip, udp, data_end, cfg,
                                   has_forward_rule, &forward_key, &forward_value, now, stats);
        }

        require_challenge = cfg->cache_challenge_required || adaptive_active;
        if (require_challenge) {
            struct filter_challenge_key challenge_key = {
                .client = client_key,
                .query_type = query_type,
            };
            struct filter_challenge_value *saved =
                bpf_map_lookup_elem(&client_challenges, &challenge_key);
            if (!saved || saved->expires_ns <= now || saved->token != request_challenge) {
                struct filter_challenge_value next = {
                    .expires_ns = now + FILTER_CHALLENGE_TTL_NS,
                    .token = bpf_get_prandom_u32() ^ client_key.src_addr ^
                             client_key.dst_addr ^ (__u32)now,
                };
                if (next.token == 0 || next.token == 0xffffffffU)
                    next.token ^= 0xa5a55a5aU;
                bpf_map_update_elem(&client_challenges, &challenge_key, &next, BPF_ANY);
                if (!budget_allow(cfg, &client_key, now, 9 + sizeof(struct iphdr) + sizeof(struct udphdr)))
                    return drop_packet(stats, FILTER_STAT_DROP_CACHE_BUDGET);
                if (stats) {
                    stats->values[FILTER_STAT_CACHE_CHALLENGES]++;
                }
                return tx_reply(ctx, l2_len, &cache_key, payload_len, 9,
                                next.token, 1);
            }
        }
        if (!budget_allow(cfg, &client_key, now,
                          cache->payload_len + sizeof(struct iphdr) + sizeof(struct udphdr)))
            return drop_packet(stats, FILTER_STAT_DROP_CACHE_BUDGET);
        if (stats) {
            stats->values[FILTER_STAT_CACHE_HITS]++;
            stats->values[FILTER_STAT_CACHE_HIT_BYTES] +=
                cache->payload_len + sizeof(struct iphdr) + sizeof(struct udphdr);
        }
        return tx_reply(ctx, l2_len, &cache_key, payload_len,
                        cache->payload_len, 0, 0);
    }
}

struct filter_tc_rewrite {
    __u32 old_addr;
    __u32 new_addr;
    __u16 old_port;
    __u16 new_port;
    __u8 source;
    __u8 protocol;
};

static __attribute__((noinline)) int tc_rewrite_packet(struct __sk_buff *skb,
                                                        __u32 ip_offset,
                                                        __u32 l4_offset,
                                                        const struct filter_tc_rewrite *rewrite)
{
    __u32 address_offset = ip_offset + (rewrite->source ?
        __builtin_offsetof(struct iphdr, saddr) : __builtin_offsetof(struct iphdr, daddr));
    __u32 port_offset = l4_offset + (rewrite->source ? 0 : sizeof(__be16));
    __u32 l4_checksum_offset = l4_offset + (rewrite->protocol == IPPROTO_TCP ?
        __builtin_offsetof(struct tcphdr, check) : __builtin_offsetof(struct udphdr, check));
    __u64 address_flags = BPF_F_PSEUDO_HDR | sizeof(__u32);
    __u64 port_flags = sizeof(__u16);
    if (rewrite->protocol == IPPROTO_UDP) {
        address_flags |= BPF_F_MARK_MANGLED_0;
        port_flags |= BPF_F_MARK_MANGLED_0;
    }
    if (bpf_l3_csum_replace(skb, ip_offset + __builtin_offsetof(struct iphdr, check),
                            rewrite->old_addr, rewrite->new_addr, sizeof(__u32)) < 0 ||
        bpf_l4_csum_replace(skb, l4_checksum_offset, rewrite->old_addr,
                            rewrite->new_addr, address_flags) < 0 ||
        bpf_l4_csum_replace(skb, l4_checksum_offset, rewrite->old_port,
                            rewrite->new_port, port_flags) < 0 ||
        bpf_skb_store_bytes(skb, address_offset, &rewrite->new_addr,
                            sizeof(rewrite->new_addr), 0) < 0 ||
        bpf_skb_store_bytes(skb, port_offset, &rewrite->new_port,
                            sizeof(rewrite->new_port), 0) < 0)
        return TC_ACT_SHOT;
    return TC_ACT_OK;
}

struct filter_tc_packet {
    struct iphdr *ip;
    struct filter_l4_ports *ports;
    __u32 ip_offset;
    __u32 l4_offset;
};

static __always_inline int parse_tc_packet(struct __sk_buff *skb,
                                            struct filter_tc_packet *packet)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    __u16 protocol;
    __u32 l2_len = sizeof(*eth);
    if ((void *)(eth + 1) > data_end)
        return 0;
    protocol = eth->h_proto;
    if (is_vlan(protocol)) {
        struct filter_vlan_hdr *vlan = data + l2_len;
        if ((void *)(vlan + 1) > data_end) return 0;
        protocol = vlan->encapsulated_proto;
        l2_len += sizeof(*vlan);
    }
    if (is_vlan(protocol)) {
        struct filter_vlan_hdr *vlan = data + l2_len;
        if ((void *)(vlan + 1) > data_end) return 0;
        protocol = vlan->encapsulated_proto;
        l2_len += sizeof(*vlan);
    }
    if (protocol != bpf_htons(ETH_P_IP))
        return 0;
    packet->ip = data + l2_len;
    if ((void *)(packet->ip + 1) > data_end || packet->ip->version != 4 ||
        packet->ip->ihl != 5 || packet->ip->ttl <= 1 ||
        (packet->ip->frag_off & bpf_htons(FILTER_IP_OFFSET_MASK | FILTER_IP_MORE_FRAGMENTS)) ||
        (packet->ip->protocol != IPPROTO_UDP && packet->ip->protocol != IPPROTO_TCP))
        return 0;
    packet->ports = (void *)packet->ip + sizeof(struct iphdr);
    if ((void *)(packet->ports + 1) > data_end)
        return 0;
    packet->ip_offset = l2_len;
    packet->l4_offset = l2_len + sizeof(struct iphdr);
    return 1;
}

SEC("tc")
int filter_tc_ingress(struct __sk_buff *skb)
{
    struct filter_tc_packet packet = {};
    struct filter_forward_rule_key rule_key = {};
    struct filter_forward_rule_value *rule;
    struct filter_tc_reverse_key reverse_key = {};
    struct filter_tc_reverse_value reverse = {};
    struct filter_tc_rewrite rewrite = {};
    struct filter_config *cfg;
    struct filter_stats *stats;
    __u32 zero = 0;
    __u64 now;
    int result;

    cfg = bpf_map_lookup_elem(&config_map, &zero);
    if (!cfg || !cfg->enabled || !cfg->forwarding_enabled ||
        cfg->version != FILTER_CONFIG_VERSION || !parse_tc_packet(skb, &packet))
        return TC_ACT_OK;
    rule_key.bind_addr = packet.ip->daddr;
    rule_key.bind_port = bpf_ntohs(packet.ports->dest);
    rule_key.protocol = packet.ip->protocol;
    rule = bpf_map_lookup_elem(&forward_rules, &rule_key);
    if (!rule) {
        rule_key.bind_addr = 0;
        rule = bpf_map_lookup_elem(&forward_rules, &rule_key);
    }
    if (!rule || rule->generation != cfg->generation ||
        rule->dataplane != FILTER_FORWARD_TC_NAT)
        return TC_ACT_OK;
    now = bpf_ktime_get_ns();
    reverse_key.client_addr = packet.ip->saddr;
    reverse_key.backend_addr = rule->backend_addr;
    reverse_key.client_port = bpf_ntohs(packet.ports->source);
    reverse_key.backend_port = rule->backend_port;
    reverse_key.protocol = packet.ip->protocol;
    reverse.bind_addr = rule_key.bind_addr ? rule_key.bind_addr : packet.ip->daddr;
    reverse.bind_port = rule_key.bind_port;
    reverse.generation = cfg->generation;
    reverse.last_seen_ns = now;
    if (bpf_map_update_elem(&tc_forward_reverse, &reverse_key, &reverse, BPF_ANY) != 0)
        return TC_ACT_SHOT;
    rewrite.old_addr = packet.ip->daddr;
    rewrite.new_addr = rule->backend_addr;
    rewrite.old_port = packet.ports->dest;
    rewrite.new_port = bpf_htons(rule->backend_port);
    rewrite.protocol = packet.ip->protocol;
    result = tc_rewrite_packet(skb, packet.ip_offset, packet.l4_offset, &rewrite);
    stats = bpf_map_lookup_elem(&stats_map, &zero);
    if (result == TC_ACT_OK && stats)
        stats->values[FILTER_STAT_TC_FORWARD_IN_PACKETS]++;
    return result;
}

SEC("tc")
int filter_tc_egress(struct __sk_buff *skb)
{
    struct filter_tc_packet packet = {};
    struct filter_tc_reverse_key key = {};
    struct filter_tc_reverse_value *reverse;
    struct filter_tc_rewrite rewrite = {.source = 1};
    struct filter_config *cfg;
    struct filter_stats *stats;
    __u32 zero = 0;
    __u64 now;
    __u64 timeout;
    int result;

    cfg = bpf_map_lookup_elem(&config_map, &zero);
    if (!cfg || !cfg->enabled || !cfg->forwarding_enabled ||
        cfg->version != FILTER_CONFIG_VERSION || !parse_tc_packet(skb, &packet))
        return TC_ACT_OK;
    key.client_addr = packet.ip->daddr;
    key.backend_addr = packet.ip->saddr;
    key.client_port = bpf_ntohs(packet.ports->dest);
    key.backend_port = bpf_ntohs(packet.ports->source);
    key.protocol = packet.ip->protocol;
    reverse = bpf_map_lookup_elem(&tc_forward_reverse, &key);
    if (!reverse)
        return TC_ACT_OK;
    now = bpf_ktime_get_ns();
    timeout = forward_timeout_ns(cfg, packet.ip->protocol);
    if (reverse->generation != cfg->generation || now - reverse->last_seen_ns > timeout) {
        bpf_map_delete_elem(&tc_forward_reverse, &key);
        return TC_ACT_OK;
    }
    reverse->last_seen_ns = now;
    rewrite.old_addr = packet.ip->saddr;
    rewrite.new_addr = reverse->bind_addr;
    rewrite.old_port = packet.ports->source;
    rewrite.new_port = bpf_htons(reverse->bind_port);
    rewrite.protocol = packet.ip->protocol;
    result = tc_rewrite_packet(skb, packet.ip_offset, packet.l4_offset, &rewrite);
    stats = bpf_map_lookup_elem(&stats_map, &zero);
    if (result == TC_ACT_OK && stats)
        stats->values[FILTER_STAT_TC_FORWARD_OUT_PACKETS]++;
    return result;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
