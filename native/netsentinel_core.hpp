#ifndef NETSENTINEL_CORE_HPP
#define NETSENTINEL_CORE_HPP

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NS_CORE_ABI_VERSION 1u
#define NS_NUM_FEATURES 8u

#define NS_PROTO_ICMP 1u
#define NS_PROTO_TCP  6u
#define NS_PROTO_UDP  17u

#define NS_TCP_FIN 0x01u
#define NS_TCP_SYN 0x02u
#define NS_TCP_RST 0x04u
#define NS_TCP_PSH 0x08u
#define NS_TCP_ACK 0x10u
#define NS_TCP_URG 0x20u

typedef enum ns_alert_flags_t {
    NS_FLAG_NONE           = 0u,
    NS_FLAG_PORT_SWEEP     = (1u << 0), /* T1046: rapid unique destination port sweep */
    NS_FLAG_SYN_FLOOD      = (1u << 1), /* T1498: high-rate SYN flood */
    NS_FLAG_DIST_SLOW_SCAN = (1u << 2)  /* T1595.001: distributed low-and-slow scan */
} ns_alert_flags_t;

/* Fixed 32-byte POD event record with natural alignment (zero implicit padding). */
typedef struct ns_event_t {
    double   timestamp; /* offset 0  (8B) - finite epoch seconds */
    uint32_t src_ip;    /* offset 8  (4B) - IPv4 integer */
    uint32_t dst_ip;    /* offset 12 (4B) - IPv4 integer */
    uint16_t src_port;  /* offset 16 (2B) */
    uint16_t dst_port;  /* offset 18 (2B) */
    uint32_t pkt_len;   /* offset 20 (4B) - packet bytes */
    uint8_t  proto;     /* offset 24 (1B) - 6=TCP, 17=UDP, 1=ICMP */
    uint8_t  tcp_flags; /* offset 25 (1B) - TCP flag bits */
    uint16_t reserved;  /* offset 26 (2B) - explicit padding */
    uint32_t flow_hash; /* offset 28 (4B) - optional flow tag / 32B alignment */
} ns_event_t;

/* Fixed 64-byte online per-source flow feature vector (8 IEEE-754 doubles). */
typedef struct ns_flow_features_t {
    double pkt_rate;         /* [0] packets/sec over active source window */
    double byte_rate;        /* [1] bytes/sec over active source window */
    double syn_ratio;        /* [2] syn_count / pkt_count in active window */
    double unique_dst_ports; /* [3] unique destination ports in active window */
    double unique_dst_ips;   /* [4] unique destination IPs in active window */
    double mean_pkt_size;    /* [5] mean packet bytes in active window */
    double iat_mean;         /* [6] Welford online mean of inter-arrival time */
    double iat_std;          /* [7] Welford online population stddev of IAT */
} ns_flow_features_t;

typedef struct ns_config_t {
    uint32_t max_sources;
    uint32_t max_ports_per_src;
    uint32_t max_dst_ips_per_src;
    uint32_t max_targets;
    uint32_t max_dist_pairs_per_target;
    uint32_t port_sweep_threshold;
    uint32_t syn_flood_threshold;
    uint32_t dist_min_sources;
    uint32_t dist_min_unique_ports;
    uint32_t dist_max_pkt_size;
    double   window_sec;
    double   syn_window_sec;
    double   dist_window_sec;
    double   alert_cooldown_sec;
} ns_config_t;

typedef struct ns_engine_stats_t {
    uint64_t events_processed;
    uint64_t port_sweep_alerts;
    uint64_t syn_flood_alerts;
    uint64_t dist_slow_scan_alerts;
    uint64_t source_evictions;
    uint64_t target_evictions;
    uint32_t active_sources;
    uint32_t active_targets;
    uint32_t max_sources_cap;
    uint32_t max_targets_cap;
} ns_engine_stats_t;

typedef struct ns_engine_t ns_engine_t;

/* ABI & lifecycle */
uint32_t ns_abi_version(void);
ns_config_t ns_default_config(void);
ns_engine_t* ns_engine_create(const ns_config_t* cfg);
void ns_engine_destroy(ns_engine_t* eng);
void ns_engine_reset(ns_engine_t* eng);

/* Single-event ingestion (streaming path) */
int ns_ingest_event(ns_engine_t* eng, const ns_event_t* ev, uint32_t* out_flags);
int ns_ingest_event_ex(
    ns_engine_t* eng,
    const ns_event_t* ev,
    uint32_t* out_flags,
    double* out_features /* optional: NS_NUM_FEATURES doubles, may be NULL */
);

/* Contiguous zero-copy batch ingestion (releases GIL via ctypes.CDLL) */
int ns_ingest_batch(
    ns_engine_t* eng,
    const ns_event_t* events,
    size_t count,
    uint32_t* out_flags,   /* optional: count uint32_t elements, may be NULL */
    double* out_features   /* optional: count * NS_NUM_FEATURES doubles, may be NULL */
);

/* Operational stats */
int ns_engine_get_stats(const ns_engine_t* eng, ns_engine_stats_t* out_stats);

/* Zero-allocation hot-path utilities */
double ns_shannon_entropy(const uint8_t* data, size_t len);
int ns_shannon_entropy_batch(
    const uint8_t* const* buffers,
    const size_t* lengths,
    size_t count,
    double* out_entropies
);
int ns_is_tls_client_hello(const uint8_t* data, size_t len);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* NETSENTINEL_CORE_HPP */
