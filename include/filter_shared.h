#ifndef LINUX_FILTER_SHARED_H
#define LINUX_FILTER_SHARED_H

#include <linux/types.h>

/* Userspace <-> BPF ABI. Bump whenever a shared map value changes. */
#define FILTER_CONFIG_VERSION 9U
#define FILTER_ONE_SECOND_NS 1000000000ULL
#define FILTER_MAX_ENDPOINTS 256U
#define FILTER_MAX_CACHE_ENTRIES (FILTER_MAX_ENDPOINTS * 3U)
#define FILTER_MAX_CACHE_PAYLOAD 1400U
#define FILTER_MAX_FORWARD_RULES 256U
#define FILTER_MAX_FORWARD_CONNECTIONS 262144U
#define FILTER_MAX_QCONNECT_ALLOW 262144U
#define FILTER_MAX_OVERVIEW_CLIENTS 16384U
#define FILTER_CAPTURE_SNAPLEN 128U
#define FILTER_MAX_DPI_RULES 8U
#define FILTER_DPI_PATTERN_MAX 32U
#define FILTER_DPI_SCAN_MAX 128U
#define FILTER_MAX_DPI_SOURCES 262144U
#define FILTER_MAX_PORT_RATE_RULES 64U
#define FILTER_MAX_PORT_RATE_SOURCES 262144U
#define FILTER_MAX_TRUST_CLIENTS 262144U
#define FILTER_TRUST_SCAN_MAX 1500U
#define FILTER_LOCK_SHARDS 256U
#define FILTER_CHALLENGE_TTL_NS (30ULL * FILTER_ONE_SECOND_NS)
#define FILTER_FRAGMENT_TTL_NS (30ULL * FILTER_ONE_SECOND_NS)

enum filter_query_type {
    FILTER_QUERY_NONE = 0,
    FILTER_QUERY_INFO = 1,
    FILTER_QUERY_PLAYER = 2,
    FILTER_QUERY_RULES = 3,
};

enum filter_endpoint_flags {
    FILTER_ENDPOINT_CACHE_INFO = 1U << 0,
    FILTER_ENDPOINT_CACHE_PLAYER = 1U << 1,
    FILTER_ENDPOINT_CACHE_RULES = 1U << 2,
};

enum filter_ban_reason {
    FILTER_BAN_PACKET_RATE = 1U << 0,
    FILTER_BAN_BYTE_RATE = 1U << 1,
    FILTER_BAN_LARGE_PACKET_RATE = 1U << 2,
    FILTER_BAN_A2S_RATE = 1U << 3,
    FILTER_BAN_QCONNECT_RATE = 1U << 4,
    FILTER_BAN_DPI_RULE = 1U << 5,
    FILTER_BAN_PORT_RATE = 1U << 6,
};

enum filter_port_rate_action {
    FILTER_PORT_RATE_ACTION_DROP = 1,
    FILTER_PORT_RATE_ACTION_BAN = 2,
};

enum filter_rate_scope {
    FILTER_RATE_SCOPE_PER_ENDPOINT = 0,
    FILTER_RATE_SCOPE_PER_PORT = 1,
    FILTER_RATE_SCOPE_GLOBAL = 2,
};

enum filter_forward_dataplane {
    FILTER_FORWARD_XDP_ROUTE = 1,
    FILTER_FORWARD_TC_NAT = 2,
};

enum filter_dpi_match_mode {
    FILTER_DPI_MATCH_EXACT = 1,
    FILTER_DPI_MATCH_CONTAINS = 2,
};

enum filter_dpi_length_op {
    FILTER_DPI_LENGTH_ANY = 0,
    FILTER_DPI_LENGTH_EQUAL = 1,
    FILTER_DPI_LENGTH_LESS = 2,
    FILTER_DPI_LENGTH_GREATER = 3,
};

enum filter_dpi_action {
    FILTER_DPI_ACTION_DROP = 1,
    FILTER_DPI_ACTION_BAN = 2,
    FILTER_DPI_ACTION_GATE = 3,
};

enum filter_geoip_mode {
    FILTER_GEOIP_OFF = 0,
    FILTER_GEOIP_BLACKLIST = 1,
    FILTER_GEOIP_WHITELIST = 2,
};

enum filter_stat_id {
    FILTER_STAT_RX_PACKETS = 0,
    FILTER_STAT_RX_BYTES,
    FILTER_STAT_IPV4_PACKETS,
    FILTER_STAT_UDP_PACKETS,
    FILTER_STAT_PROTECTED_PACKETS,
    FILTER_STAT_PASSED_PACKETS,
    FILTER_STAT_WHITELIST_PASSES,
    FILTER_STAT_A2S_PACKETS,
    FILTER_STAT_QCONNECT_PACKETS,
    FILTER_STAT_LARGE_PACKETS,
    FILTER_STAT_DROPPED_PACKETS,
    FILTER_STAT_DROP_BLACKLIST,
    FILTER_STAT_DROP_WHITELIST_ONLY,
    FILTER_STAT_DROP_ALL_UDP,
    FILTER_STAT_DROP_BANNED,
    FILTER_STAT_DROP_IPV4_FRAGMENT,
    FILTER_STAT_DROP_PACKET_RATE,
    FILTER_STAT_DROP_BYTE_RATE,
    FILTER_STAT_DROP_LARGE_PACKET_RATE,
    FILTER_STAT_DROP_A2S_GLOBAL_RATE,
    FILTER_STAT_DROP_A2S_IP_RATE,
    FILTER_STAT_DROP_QCONNECT_GATE,
    FILTER_STAT_DROP_QCONNECT_RATE,
    FILTER_STAT_DROP_CACHE_BUDGET,
    FILTER_STAT_DROP_CACHE_CHALLENGE,
    FILTER_STAT_MALFORMED_PACKETS,
    FILTER_STAT_BAN_INSERT_FAILED,
    FILTER_STAT_ADAPTIVE_ACTIVATIONS,
    FILTER_STAT_CACHE_HITS,
    FILTER_STAT_CACHE_HIT_BYTES,
    FILTER_STAT_CACHE_MISSES,
    FILTER_STAT_CACHE_EXPIRED,
    FILTER_STAT_CACHE_BYPASS_INELIGIBLE,
    FILTER_STAT_CACHE_BYPASS_NO_ENDPOINT,
    FILTER_STAT_CACHE_BYPASS_TX_DISABLED,
    FILTER_STAT_CACHE_CHALLENGES,
    FILTER_STAT_FORWARD_IN_PACKETS,
    FILTER_STAT_FORWARD_IN_BYTES,
    FILTER_STAT_FORWARD_OUT_PACKETS,
    FILTER_STAT_FORWARD_OUT_BYTES,
    FILTER_STAT_FORWARD_NEW_CONNECTIONS,
    FILTER_STAT_FORWARD_ALLOC_FAILURES,
    FILTER_STAT_FORWARD_FIB_FAILURES,
    FILTER_STAT_FORWARD_INVALID_PACKETS,
    FILTER_STAT_DROP_CACHE_ONLY,
    FILTER_STAT_QCONNECT_GRANTED,
    FILTER_STAT_QCONNECT_ALLOW_HIT,
    FILTER_STAT_DROP_QCONNECT_DEFAULT_DENY,
    FILTER_STAT_DROP_QCONNECT_TOO_FAST,
    FILTER_STAT_DROP_QCONNECT_TOO_SLOW,
    FILTER_STAT_DPI_MATCHES,
    FILTER_STAT_DROP_DPI_RATE,
    FILTER_STAT_DROP_DPI_GATE,
    FILTER_STAT_DPI_GATE_GRANTED,
    FILTER_STAT_DROP_GEOIP,
    FILTER_STAT_PORT_RATE_MATCHES,
    FILTER_STAT_DROP_PORT_RATE,
    FILTER_STAT_PORT_RATE_BANS,
    FILTER_STAT_TRUST_LEVEL1,
    FILTER_STAT_TRUST_LEVEL2,
    FILTER_STAT_TRUST_LEVEL3,
    FILTER_STAT_DROP_TRUST_LEVEL,
    FILTER_STAT_FAILSAFE_ACTIVATIONS,
    FILTER_STAT_DROP_FAILSAFE,
    FILTER_STAT_TC_FORWARD_IN_PACKETS,
    FILTER_STAT_TC_FORWARD_OUT_PACKETS,
    FILTER_STAT_COUNT
};

struct filter_config {
    __u32 version;
    __u32 generation;

    __u16 port_min;
    __u16 port_max;

    __u8 enabled;
    __u8 drop_all_udp;
    __u8 whitelist_only;
    __u8 a2s_enabled;
    __u8 qconnect_enabled;
    __u8 drop_ipv4_fragments;
    __u8 has_whitelist;
    __u8 has_blacklist;

    __u8 adaptive_enabled;
    __u8 query_cache_enabled;
    __u8 cache_challenge_required;
    __u8 cache_tx_enabled;
    __u8 forwarding_enabled;
    __u8 forward_allocation_attempts;
    __u16 forward_source_port_min;
    __u16 forward_source_port_max;
    __u16 forward_reserved;

    __u32 a2s_global_pps;
    __u32 a2s_per_ip_pps;
    __u32 a2s_ban_seconds;

    __u32 qconnect_attempts;
    __u32 qconnect_gate_window_ms;
    __u32 qconnect_flood_pps;
    __u32 qconnect_flood_window_ms;
    __u32 qconnect_ban_seconds;

    __u32 max_packets_per_sec;
    __u32 max_bytes_per_sec;
    __u32 max_large_packets_per_sec;
    __u32 large_packet_bytes;
    __u32 rate_ban_seconds;

    __u32 adaptive_a2s_pps;
    __u32 adaptive_qconnect_pps;
    __u32 adaptive_violation_pps;
    __u32 adaptive_hold_seconds;
    __u32 adaptive_a2s_per_ip_pps;
    __u32 adaptive_qconnect_attempts;

    __u64 cache_global_bytes_per_sec;
    __u64 cache_source_bytes_per_sec;

    __u32 forward_udp_timeout_seconds;
    __u32 forward_tcp_timeout_seconds;

    __u16 capture_port;
    __u8 cache_only;
    __u8 capture_enabled;

    __u32 qconnect_allow_seconds;
    __u8 qconnect_default_deny;
    __u8 overview_stats_enabled;
    __u8 qconnect_csgo_mode;
    __u8 rate_scope;
    __u32 qconnect_delay_min_ms;

    __u8 dpi_enabled;
    __u8 dpi_rule_count;
    __u8 geoip_enabled;
    __u8 geoip_mode;

    __u8 port_rate_enabled;
    __u8 failsafe_enabled;
    __u8 trust_mode_enabled;
    __u8 normal_required_trust;

    __u32 trust_level1_ttl_seconds;
    __u32 trust_level2_ttl_seconds;
    __u32 trust_level3_ttl_seconds;
    __u32 failsafe_udp_enter_pps;
    __u32 failsafe_udp_exit_pps;
    __u32 failsafe_a2s_enter_pps;
    __u32 failsafe_a2s_exit_pps;
    __u32 failsafe_qconnect_enter_pps;
    __u32 failsafe_qconnect_exit_pps;
    __u32 failsafe_enter_seconds;
    __u32 failsafe_exit_seconds;
};

struct filter_capture_event {
    __u64 timestamp_ns;
    __u32 ifindex;
    __u32 src_addr;
    __u32 dst_addr;
    __u32 packet_len;
    __u16 src_port;
    __u16 dst_port;
    __u16 l4_len;
    __u16 payload_len;
    __u8 protocol;
    __u8 captured_len;
    __u8 truncated;
    __u8 reserved[3];
    __u8 packet_data[FILTER_CAPTURE_SNAPLEN];
};

struct filter_dpi_rule {
    __u32 generation;
    __u32 per_ip_pps;
    __u32 global_pps;
    __u32 ban_seconds;
    __u32 gate_min_ms;
    __u32 gate_max_ms;
    __u32 gate_allow_seconds;
    __u16 length_value;
    __u16 port;
    __u8 enabled;
    __u8 protocol;
    __u8 match_mode;
    __u8 length_op;
    __u8 action;
    __u8 gate_attempts;
    __u8 pattern_len;
    __u8 anchor_offset;
    __u8 anchor_byte;
    __u8 reserved[1];
    __u8 pattern[FILTER_DPI_PATTERN_MAX];
    __u8 pattern_mask[FILTER_DPI_PATTERN_MAX];
};

struct filter_dpi_source_key {
    __u32 src_addr;
    __u16 rule_id;
    __u16 reserved;
};

struct filter_dpi_rate_value {
    __u64 window_start_ns;
    __u64 last_gate_ns;
    __u64 packets;
    __u32 gate_attempts;
    __u32 reserved;
};

struct filter_dpi_allow_value {
    __u64 expires_ns;
};

struct filter_forward_rule_key {
    __u32 bind_addr;
    __u16 bind_port;
    __u8 protocol;
    __u8 reserved;
};

struct filter_forward_rule_value {
    __u32 backend_addr;
    __u16 backend_port;
    __u16 reserved;
    __u32 generation;
    __u8 dataplane;
    __u8 padding[3];
};

struct filter_port_rate_policy {
    __u32 generation;
    __u32 max_packets;
    __u32 window_seconds;
    __u32 ban_seconds;
    __u8 enabled;
    __u8 action;
    __u16 rule_id;
};

struct filter_port_rate_key {
    __u32 src_addr;
    __u32 dst_addr;
    __u16 dst_port;
    __u16 reserved;
};

struct filter_port_rate_value {
    __u64 window_start_ns;
    __u64 packets;
};

struct filter_trust_value {
    __u64 expires_ns;
    __u8 level;
    __u8 reserved[7];
};

enum filter_failsafe_reason {
    FILTER_FAILSAFE_UDP = 1U << 0,
    FILTER_FAILSAFE_A2S = 1U << 1,
    FILTER_FAILSAFE_QCONNECT = 1U << 2,
};

struct filter_failsafe_state {
    __u64 window_start_ns;
    __u64 active_since_ns;
    __u32 udp_packets;
    __u32 a2s_packets;
    __u32 qconnect_packets;
    __u32 last_udp_pps;
    __u32 last_a2s_pps;
    __u32 last_qconnect_pps;
    __u32 high_seconds;
    __u32 low_seconds;
    __u32 reason;
    __u8 active;
    __u8 reserved[3];
};

struct filter_forward_conn_key {
    __u32 client_addr;
    __u32 bind_addr;
    __u16 client_port;
    __u16 bind_port;
    __u8 protocol;
    __u8 reserved[3];
};

struct filter_forward_conn_value {
    __u32 backend_addr;
    __u16 backend_port;
    __u16 translated_port;
    __u32 generation;
    __u32 reserved;
    __u64 last_seen_ns;
};

struct filter_forward_reverse_key {
    __u32 bind_addr;
    __u32 backend_addr;
    __u16 translated_port;
    __u16 backend_port;
    __u8 protocol;
    __u8 reserved[3];
};

struct filter_forward_reverse_value {
    __u32 client_addr;
    __u16 client_port;
    __u16 bind_port;
    __u32 generation;
    __u32 reserved;
    __u64 last_seen_ns;
};

struct filter_forward_allocator {
    __u32 cursor;
};

struct filter_tc_reverse_key {
    __u32 client_addr;
    __u32 backend_addr;
    __u16 client_port;
    __u16 backend_port;
    __u8 protocol;
    __u8 reserved[3];
};

struct filter_tc_reverse_value {
    __u32 bind_addr;
    __u16 bind_port;
    __u16 reserved;
    __u32 generation;
    __u32 padding;
    __u64 last_seen_ns;
};

struct filter_cidr_key {
    __u32 prefix_len;
    __u32 addr;
};

/* All policy state is isolated by source and public destination endpoint. */
struct filter_client_key {
    __u32 src_addr;
    __u32 dst_addr;
    __u16 dst_port;
    __u16 reserved;
};

struct filter_client_state {
    __u64 traffic_window_ns;
    __u64 a2s_window_ns;
    __u64 qconnect_gate_window_ns;
    __u64 qconnect_flood_window_ns;
    __u64 packets;
    __u64 bytes;
    __u64 large_packets;
    __u32 a2s_packets;
    __u32 qconnect_gate_attempts;
    __u32 qconnect_flood_packets;
    __u32 adaptive_active_seen;
};

struct filter_ban_value {
    __u64 until_ns;
    __u32 reasons;
    __u32 reserved;
};

struct filter_global_rate {
    __u64 window_start_ns;
    __u64 packets;
};

struct filter_endpoint_key {
    __u32 addr;
    __u16 port;
    __u16 reserved;
};

struct filter_endpoint_value {
    __u32 generation;
    __u32 flags;
};

struct filter_adaptive_state {
    __u64 window_start_ns;
    __u64 attack_until_ns;
    __u32 a2s_packets;
    __u32 qconnect_packets;
    __u32 baseline_violations;
    __u32 reserved;
};

struct filter_fragment_key {
    __u32 src_addr;
    __u32 dst_addr;
    __u16 identification;
    __u8 protocol;
    __u8 reserved;
};

struct filter_fragment_value {
    __u64 expires_ns;
    __u16 dst_port;
    __u16 reserved;
};

struct filter_cache_key {
    __u32 frontend_addr;
    __u16 frontend_port;
    __u8 query_type;
    __u8 reserved;
};

struct filter_cache_value {
    __u64 hard_expiry_ns;
    __u32 generation;
    __u16 payload_len;
    __u16 reserved;
    __u8 payload[FILTER_MAX_CACHE_PAYLOAD];
};

struct filter_challenge_key {
    struct filter_client_key client;
    __u8 query_type;
    __u8 reserved[3];
};

struct filter_challenge_value {
    __u64 expires_ns;
    __u32 token;
    __u32 reserved;
};

struct filter_budget_value {
    __u64 window_start_ns;
    __u64 bytes;
};

struct filter_qconnect_allow_value {
    __u64 expires_ns;
};

struct filter_overview_value {
    __u64 last_seen_ns;
    __u64 last_a2s_ns;
    __u64 last_qconnect_ns;
    __u64 a2s_queries;
    __u64 qconnect_queries;
};

struct filter_stats {
    __u64 values[FILTER_STAT_COUNT];
};

#endif
