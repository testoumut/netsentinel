#include "netsentinel_core.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <new>
#include <vector>

static_assert(sizeof(ns_event_t) == 32, "ns_event_t must be exactly 32 bytes with zero implicit padding");
static_assert(sizeof(ns_flow_features_t) == 64, "ns_flow_features_t must be exactly 64 bytes");

namespace {

constexpr uint32_t kMaxSourcesHardCap = 1u << 20;
constexpr uint32_t kMaxTargetsHardCap = 1u << 18;
constexpr uint32_t kMaxPerEntrySetHardCap = 65536u;
constexpr int32_t  kEmptyBucket = -1;

inline size_t next_pow2(size_t n) noexcept {
    size_t p = 16;
    while (p < n && p < (size_t(1) << 30)) {
        p <<= 1;
    }
    return p;
}

inline uint64_t mix_u32(uint32_t x) noexcept {
    uint64_t z = static_cast<uint64_t>(x) + 0x9e3779b97f4a7c15ULL;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

inline uint64_t mix_u64(uint64_t x) noexcept {
    uint64_t z = x + 0x9e3779b97f4a7c15ULL;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

/*
 * Bounded flat open-addressing set with generation-counter O(1) clear.
 * Allocates lazily on first insertion and never grows past its bounded capacity.
 */
template <typename KeyT>
class BoundedGenSet {
public:
    BoundedGenSet() = default;

    void configure(uint32_t max_items) {
        max_items_ = std::max<uint32_t>(1u, std::min<uint32_t>(max_items, kMaxPerEntrySetHardCap));
        count_ = 0;
        gen_ = 1;
        if (!slots_.empty()) {
            slots_.clear();
            slots_.shrink_to_fit();
        }
        mask_ = 0;
    }

    void clear_fast() noexcept {
        count_ = 0;
        if (slots_.empty()) {
            return;
        }
        if (gen_ == std::numeric_limits<uint32_t>::max()) {
            for (auto& s : slots_) {
                s.gen = 0;
            }
            gen_ = 1;
        } else {
            ++gen_;
        }
    }

    /* Returns true if newly inserted; false if already present or at cap. */
    bool insert(KeyT key) {
        if (slots_.empty()) {
            const size_t cap = next_pow2(static_cast<size_t>(max_items_) * 2u);
            slots_.assign(cap, Slot{KeyT{}, 0u});
            mask_ = cap - 1u;
            gen_ = 1u;
        }

        size_t pos = hash_key(key) & mask_;
        while (true) {
            Slot& s = slots_[pos];
            if (s.gen != gen_) {
                if (count_ >= max_items_) {
                    return false;
                }
                s.key = key;
                s.gen = gen_;
                ++count_;
                return true;
            }
            if (s.key == key) {
                return false;
            }
            pos = (pos + 1u) & mask_;
        }
    }

    uint32_t size() const noexcept { return count_; }

private:
    struct Slot {
        KeyT     key{};
        uint32_t gen{0};
    };

    static size_t hash_key(KeyT k) noexcept {
        if constexpr (sizeof(KeyT) <= 4) {
            return static_cast<size_t>(mix_u32(static_cast<uint32_t>(k)));
        } else {
            return static_cast<size_t>(mix_u64(static_cast<uint64_t>(k)));
        }
    }

    std::vector<Slot> slots_;
    size_t            mask_{0};
    uint32_t          max_items_{64};
    uint32_t          count_{0};
    uint32_t          gen_{1};
};

/*
 * Bounded flat open-addressing LRU cache with backward-shift deletion.
 * Zero tombstones, O(1) lookup/insert/eviction, and zero hot-path allocations
 * once capacity slots have been populated.
 */
template <typename EntryT>
class BoundedLruTable {
public:
    explicit BoundedLruTable(uint32_t capacity)
        : capacity_(std::max<uint32_t>(1u, capacity)) {
        const size_t table_sz = next_pow2(static_cast<size_t>(capacity_) * 2u + 1u);
        buckets_.assign(table_sz, kEmptyBucket);
        mask_ = table_sz - 1u;
        nodes_.reserve(capacity_);
    }

    void reset() {
        std::fill(buckets_.begin(), buckets_.end(), kEmptyBucket);
        nodes_.clear();
        head_ = -1;
        tail_ = -1;
        evictions_ = 0;
    }

    uint32_t size() const noexcept { return static_cast<uint32_t>(nodes_.size()); }
    uint32_t capacity() const noexcept { return capacity_; }
    uint64_t evictions() const noexcept { return evictions_; }

    /*
     * Find existing entry or insert a new one (evicting LRU tail if full).
     * Sets *out_is_new = true when created or recycled from an evicted slot.
     */
    EntryT& get_or_create(uint32_t key, bool* out_is_new) {
        size_t pos = static_cast<size_t>(mix_u32(key)) & mask_;
        while (buckets_[pos] != kEmptyBucket) {
            const int32_t idx = buckets_[pos];
            if (nodes_[static_cast<size_t>(idx)].key == key) {
                move_to_front(idx);
                if (out_is_new) {
                    *out_is_new = false;
                }
                return nodes_[static_cast<size_t>(idx)].entry;
            }
            pos = (pos + 1u) & mask_;
        }

        int32_t idx = -1;
        if (nodes_.size() < capacity_) {
            idx = static_cast<int32_t>(nodes_.size());
            nodes_.push_back(Node{key, -1, -1, EntryT{}});
            attach_front(idx);
            insert_bucket(key, idx);
        } else {
            /* Evict LRU tail slot in-place (zero allocation). */
            idx = tail_;
            const uint32_t old_key = nodes_[static_cast<size_t>(idx)].key;
            erase_bucket(old_key);
            nodes_[static_cast<size_t>(idx)].key = key;
            move_to_front(idx);
            insert_bucket(key, idx);
            ++evictions_;
        }

        if (out_is_new) {
            *out_is_new = true;
        }
        return nodes_[static_cast<size_t>(idx)].entry;
    }

private:
    struct Node {
        uint32_t key{0};
        int32_t  prev{-1};
        int32_t  next{-1};
        EntryT   entry{};
    };

    void attach_front(int32_t idx) noexcept {
        Node& n = nodes_[static_cast<size_t>(idx)];
        n.prev = -1;
        n.next = head_;
        if (head_ != -1) {
            nodes_[static_cast<size_t>(head_)].prev = idx;
        } else {
            tail_ = idx;
        }
        head_ = idx;
    }

    void move_to_front(int32_t idx) noexcept {
        if (idx == head_) {
            return;
        }
        Node& n = nodes_[static_cast<size_t>(idx)];
        const int32_t p = n.prev;
        const int32_t nx = n.next;
        if (p != -1) {
            nodes_[static_cast<size_t>(p)].next = nx;
        }
        if (nx != -1) {
            nodes_[static_cast<size_t>(nx)].prev = p;
        } else {
            tail_ = p;
        }
        n.prev = -1;
        n.next = head_;
        if (head_ != -1) {
            nodes_[static_cast<size_t>(head_)].prev = idx;
        }
        head_ = idx;
    }

    void insert_bucket(uint32_t key, int32_t idx) noexcept {
        size_t pos = static_cast<size_t>(mix_u32(key)) & mask_;
        while (buckets_[pos] != kEmptyBucket) {
            pos = (pos + 1u) & mask_;
        }
        buckets_[pos] = idx;
    }

    /* Backward-shift deletion: zero tombstones, maintains linear-probe invariant. */
    void erase_bucket(uint32_t key) noexcept {
        size_t pos = static_cast<size_t>(mix_u32(key)) & mask_;
        while (buckets_[pos] != kEmptyBucket) {
            const int32_t idx = buckets_[pos];
            if (nodes_[static_cast<size_t>(idx)].key == key) {
                break;
            }
            pos = (pos + 1u) & mask_;
        }
        if (buckets_[pos] == kEmptyBucket) {
            return;
        }
        size_t empty = pos;
        size_t cur = (pos + 1u) & mask_;
        while (buckets_[cur] != kEmptyBucket) {
            const int32_t cur_idx = buckets_[cur];
            const size_t ideal = static_cast<size_t>(mix_u32(nodes_[static_cast<size_t>(cur_idx)].key)) & mask_;
            if (((empty - ideal) & mask_) < ((cur - ideal) & mask_)) {
                buckets_[empty] = cur_idx;
                empty = cur;
            }
            cur = (cur + 1u) & mask_;
        }
        buckets_[empty] = kEmptyBucket;
    }

    uint32_t             capacity_{1};
    size_t               mask_{0};
    std::vector<int32_t> buckets_;
    std::vector<Node>    nodes_;
    int32_t              head_{-1};
    int32_t              tail_{-1};
    uint64_t             evictions_{0};
};

struct SourceState {
    bool                    configured{false};
    double                  win_start_ts{0.0};
    uint64_t                win_pkts{0};
    uint64_t                win_bytes{0};
    uint64_t                win_syns{0};
    double                  syn_win_start_ts{0.0};
    uint32_t                syn_win_count{0};
    bool                    has_last_ts{false};
    double                  last_ts{0.0};
    uint64_t                iat_count{0};
    double                  iat_mean{0.0};
    double                  iat_m2{0.0};
    double                  last_sweep_alert_ts{-1.0};
    double                  last_syn_alert_ts{-1.0};
    BoundedGenSet<uint16_t> dst_ports;
    BoundedGenSet<uint32_t> dst_ips;

    void init_or_reset(double ts, uint32_t max_ports, uint32_t max_dst_ips) {
        if (!configured) {
            dst_ports.configure(max_ports);
            dst_ips.configure(max_dst_ips);
            configured = true;
        } else {
            dst_ports.clear_fast();
            dst_ips.clear_fast();
        }
        win_start_ts = ts;
        win_pkts = 0;
        win_bytes = 0;
        win_syns = 0;
        syn_win_start_ts = ts;
        syn_win_count = 0;
        has_last_ts = false;
        last_ts = ts;
        iat_count = 0;
        iat_mean = 0.0;
        iat_m2 = 0.0;
        last_sweep_alert_ts = -1.0;
        last_syn_alert_ts = -1.0;
    }

    void reset_feature_window(double ts) noexcept {
        win_start_ts = ts;
        win_pkts = 0;
        win_bytes = 0;
        win_syns = 0;
        has_last_ts = false;
        last_ts = ts;
        iat_count = 0;
        iat_mean = 0.0;
        iat_m2 = 0.0;
        dst_ports.clear_fast();
        dst_ips.clear_fast();
    }
};

struct TargetState {
    bool                    configured{false};
    double                  win_start_ts{0.0};
    double                  last_alert_ts{-1.0};
    BoundedGenSet<uint64_t> src_port_pairs;
    BoundedGenSet<uint32_t> unique_sources;
    BoundedGenSet<uint16_t> unique_ports;

    void init_or_reset(double ts, uint32_t max_pairs) {
        if (!configured) {
            src_port_pairs.configure(max_pairs);
            unique_sources.configure(max_pairs);
            unique_ports.configure(max_pairs);
            configured = true;
        } else {
            src_port_pairs.clear_fast();
            unique_sources.clear_fast();
            unique_ports.clear_fast();
        }
        win_start_ts = ts;
        last_alert_ts = -1.0;
    }

    void reset_window(double ts) noexcept {
        win_start_ts = ts;
        src_port_pairs.clear_fast();
        unique_sources.clear_fast();
        unique_ports.clear_fast();
    }
};

inline ns_config_t sanitize_config(const ns_config_t* raw) noexcept {
    ns_config_t cfg = ns_default_config();
    if (!raw) {
        return cfg;
    }
    cfg.max_sources = std::clamp<uint32_t>(raw->max_sources ? raw->max_sources : cfg.max_sources, 1u, kMaxSourcesHardCap);
    cfg.max_ports_per_src = std::clamp<uint32_t>(raw->max_ports_per_src ? raw->max_ports_per_src : cfg.max_ports_per_src, 1u, kMaxPerEntrySetHardCap);
    cfg.max_dst_ips_per_src = std::clamp<uint32_t>(raw->max_dst_ips_per_src ? raw->max_dst_ips_per_src : cfg.max_dst_ips_per_src, 1u, kMaxPerEntrySetHardCap);
    cfg.max_targets = std::clamp<uint32_t>(raw->max_targets ? raw->max_targets : cfg.max_targets, 1u, kMaxTargetsHardCap);
    cfg.max_dist_pairs_per_target = std::clamp<uint32_t>(raw->max_dist_pairs_per_target ? raw->max_dist_pairs_per_target : cfg.max_dist_pairs_per_target, 1u, kMaxPerEntrySetHardCap);
    cfg.port_sweep_threshold = std::max<uint32_t>(1u, raw->port_sweep_threshold ? raw->port_sweep_threshold : cfg.port_sweep_threshold);
    cfg.syn_flood_threshold = std::max<uint32_t>(1u, raw->syn_flood_threshold ? raw->syn_flood_threshold : cfg.syn_flood_threshold);
    cfg.dist_min_sources = std::max<uint32_t>(1u, raw->dist_min_sources ? raw->dist_min_sources : cfg.dist_min_sources);
    cfg.dist_min_unique_ports = std::max<uint32_t>(1u, raw->dist_min_unique_ports ? raw->dist_min_unique_ports : cfg.dist_min_unique_ports);
    cfg.dist_max_pkt_size = raw->dist_max_pkt_size ? raw->dist_max_pkt_size : cfg.dist_max_pkt_size;
    if (std::isfinite(raw->window_sec) && raw->window_sec > 0.0) {
        cfg.window_sec = raw->window_sec;
    }
    if (std::isfinite(raw->syn_window_sec) && raw->syn_window_sec > 0.0) {
        cfg.syn_window_sec = raw->syn_window_sec;
    }
    if (std::isfinite(raw->dist_window_sec) && raw->dist_window_sec > 0.0) {
        cfg.dist_window_sec = raw->dist_window_sec;
    }
    if (std::isfinite(raw->alert_cooldown_sec) && raw->alert_cooldown_sec >= 0.0) {
        cfg.alert_cooldown_sec = raw->alert_cooldown_sec;
    }
    return cfg;
}

} // namespace

struct ns_engine_t {
    ns_config_t                  cfg;
    BoundedLruTable<SourceState> sources;
    BoundedLruTable<TargetState> targets;
    uint64_t                     events_processed{0};
    uint64_t                     port_sweep_alerts{0};
    uint64_t                     syn_flood_alerts{0};
    uint64_t                     dist_slow_scan_alerts{0};

    explicit ns_engine_t(const ns_config_t& c)
        : cfg(c), sources(c.max_sources), targets(c.max_targets) {}

    inline int process_one(const ns_event_t& ev, uint32_t* out_flags, double* out_features) {
        const double ts = ev.timestamp;
        if (!std::isfinite(ts)) {
            return -2;
        }

        uint32_t flags = NS_FLAG_NONE;
        const bool is_tcp = (ev.proto == NS_PROTO_TCP);
        const bool is_syn_only = is_tcp && ((ev.tcp_flags & NS_TCP_SYN) != 0u) && ((ev.tcp_flags & NS_TCP_ACK) == 0u);
        const bool is_scan_flag = is_tcp && ((ev.tcp_flags & (NS_TCP_SYN | NS_TCP_FIN)) != 0u) && ((ev.tcp_flags & NS_TCP_ACK) == 0u);

        bool src_is_new = false;
        SourceState& src = sources.get_or_create(ev.src_ip, &src_is_new);
        if (src_is_new) {
            src.init_or_reset(ts, cfg.max_ports_per_src, cfg.max_dst_ips_per_src);
        } else {
            if ((ts - src.win_start_ts) >= cfg.window_sec || ts < (src.win_start_ts - cfg.window_sec)) {
                src.reset_feature_window(ts);
            }
            if ((ts - src.syn_win_start_ts) >= cfg.syn_window_sec || ts < (src.syn_win_start_ts - cfg.syn_window_sec)) {
                src.syn_win_start_ts = ts;
                src.syn_win_count = 0;
            }
        }

        /* Welford's online algorithm for inter-arrival time mean & population stddev. */
        if (src.has_last_ts) {
            const double dt = (ts >= src.last_ts) ? (ts - src.last_ts) : 0.0;
            ++src.iat_count;
            const double delta = dt - src.iat_mean;
            src.iat_mean += delta / static_cast<double>(src.iat_count);
            const double delta2 = dt - src.iat_mean;
            src.iat_m2 += delta * delta2;
        }
        src.last_ts = ts;
        src.has_last_ts = true;

        ++src.win_pkts;
        src.win_bytes += static_cast<uint64_t>(ev.pkt_len);
        if (is_syn_only) {
            ++src.win_syns;
            ++src.syn_win_count;
        }
        src.dst_ports.insert(ev.dst_port);
        src.dst_ips.insert(ev.dst_ip);

        /* 1. Rapid Port Sweep check (T1046) */
        if (is_scan_flag && src.dst_ports.size() >= cfg.port_sweep_threshold) {
            if (src.last_sweep_alert_ts < 0.0 || (ts - src.last_sweep_alert_ts) >= cfg.alert_cooldown_sec) {
                src.last_sweep_alert_ts = ts;
                flags |= NS_FLAG_PORT_SWEEP;
                ++port_sweep_alerts;
            }
        }

        /* 2. High-Rate SYN Flood check (T1498) */
        if (is_syn_only && src.syn_win_count >= cfg.syn_flood_threshold) {
            if (src.last_syn_alert_ts < 0.0 || (ts - src.last_syn_alert_ts) >= cfg.alert_cooldown_sec) {
                src.last_syn_alert_ts = ts;
                flags |= NS_FLAG_SYN_FLOOD;
                ++syn_flood_alerts;
            }
        }

        /* 3. Distributed Low-and-Slow Scan check (T1595.001) */
        if (is_syn_only && ev.pkt_len <= cfg.dist_max_pkt_size) {
            bool tgt_is_new = false;
            TargetState& tgt = targets.get_or_create(ev.dst_ip, &tgt_is_new);
            if (tgt_is_new) {
                tgt.init_or_reset(ts, cfg.max_dist_pairs_per_target);
            } else if ((ts - tgt.win_start_ts) >= cfg.dist_window_sec || ts < (tgt.win_start_ts - cfg.dist_window_sec)) {
                tgt.reset_window(ts);
            }

            const uint64_t pair_key = (static_cast<uint64_t>(ev.src_ip) << 16) | static_cast<uint64_t>(ev.dst_port);
            if (tgt.src_port_pairs.insert(pair_key)) {
                tgt.unique_sources.insert(ev.src_ip);
                tgt.unique_ports.insert(ev.dst_port);
            }

            if (tgt.unique_sources.size() >= cfg.dist_min_sources &&
                tgt.unique_ports.size() >= cfg.dist_min_unique_ports) {
                if (tgt.last_alert_ts < 0.0 || (ts - tgt.last_alert_ts) >= cfg.alert_cooldown_sec) {
                    tgt.last_alert_ts = ts;
                    flags |= NS_FLAG_DIST_SLOW_SCAN;
                    ++dist_slow_scan_alerts;
                }
            }
        }

        ++events_processed;

        if (out_flags) {
            *out_flags = flags;
        }
        if (out_features) {
            const double span = ts - src.win_start_ts;
            const double elapsed = (span >= 1e-3) ? span : 1.0;
            const double pkts_d = static_cast<double>(src.win_pkts);
            const double bytes_d = static_cast<double>(src.win_bytes);
            const double iat_var = (src.iat_count >= 2u)
                                       ? std::max(0.0, src.iat_m2 / static_cast<double>(src.iat_count))
                                       : 0.0;
            out_features[0] = pkts_d / elapsed;
            out_features[1] = bytes_d / elapsed;
            out_features[2] = static_cast<double>(src.win_syns) / pkts_d;
            out_features[3] = static_cast<double>(src.dst_ports.size());
            out_features[4] = static_cast<double>(src.dst_ips.size());
            out_features[5] = bytes_d / pkts_d;
            out_features[6] = src.iat_mean;
            out_features[7] = std::sqrt(iat_var);
        }
        return 0;
    }
};

extern "C" {

uint32_t ns_abi_version(void) {
    return NS_CORE_ABI_VERSION;
}

ns_config_t ns_default_config(void) {
    ns_config_t cfg{};
    cfg.max_sources = 4096u;
    cfg.max_ports_per_src = 256u;
    cfg.max_dst_ips_per_src = 256u;
    cfg.max_targets = 1024u;
    cfg.max_dist_pairs_per_target = 512u;
    cfg.port_sweep_threshold = 15u;
    cfg.syn_flood_threshold = 100u;
    cfg.dist_min_sources = 3u;
    cfg.dist_min_unique_ports = 20u;
    cfg.dist_max_pkt_size = 120u;
    cfg.window_sec = 10.0;
    cfg.syn_window_sec = 5.0;
    cfg.dist_window_sec = 180.0;
    cfg.alert_cooldown_sec = 30.0;
    return cfg;
}

ns_engine_t* ns_engine_create(const ns_config_t* cfg) {
    try {
        const ns_config_t clean = sanitize_config(cfg);
        return new (std::nothrow) ns_engine_t(clean);
    } catch (...) {
        return nullptr;
    }
}

void ns_engine_destroy(ns_engine_t* eng) {
    delete eng;
}

void ns_engine_reset(ns_engine_t* eng) {
    if (!eng) {
        return;
    }
    try {
        eng->sources.reset();
        eng->targets.reset();
        eng->events_processed = 0;
        eng->port_sweep_alerts = 0;
        eng->syn_flood_alerts = 0;
        eng->dist_slow_scan_alerts = 0;
    } catch (...) {
        /* Safe across C ABI boundary */
    }
}

int ns_ingest_event(ns_engine_t* eng, const ns_event_t* ev, uint32_t* out_flags) {
    return ns_ingest_event_ex(eng, ev, out_flags, nullptr);
}

int ns_ingest_event_ex(
    ns_engine_t* eng,
    const ns_event_t* ev,
    uint32_t* out_flags,
    double* out_features
) {
    if (!eng || !ev) {
        return -1;
    }
    try {
        return eng->process_one(*ev, out_flags, out_features);
    } catch (...) {
        return -3;
    }
}

int ns_ingest_batch(
    ns_engine_t* eng,
    const ns_event_t* events,
    size_t count,
    uint32_t* out_flags,
    double* out_features
) {
    if (!eng) {
        return -1;
    }
    if (count == 0u) {
        return 0;
    }
    if (!events) {
        return -1;
    }
    /* Guard feature-offset integer overflow for very large counts. */
    if (out_features && count > (std::numeric_limits<size_t>::max() / NS_NUM_FEATURES)) {
        return -1;
    }
    try {
        for (size_t i = 0; i < count; ++i) {
            uint32_t* flag_ptr = out_flags ? (out_flags + i) : nullptr;
            double* feat_ptr = out_features ? (out_features + (i * NS_NUM_FEATURES)) : nullptr;
            const int rc = eng->process_one(events[i], flag_ptr, feat_ptr);
            if (rc != 0) {
                return rc;
            }
        }
        return 0;
    } catch (...) {
        return -3;
    }
}

int ns_engine_get_stats(const ns_engine_t* eng, ns_engine_stats_t* out_stats) {
    if (!eng || !out_stats) {
        return -1;
    }
    out_stats->events_processed = eng->events_processed;
    out_stats->port_sweep_alerts = eng->port_sweep_alerts;
    out_stats->syn_flood_alerts = eng->syn_flood_alerts;
    out_stats->dist_slow_scan_alerts = eng->dist_slow_scan_alerts;
    out_stats->source_evictions = eng->sources.evictions();
    out_stats->target_evictions = eng->targets.evictions();
    out_stats->active_sources = eng->sources.size();
    out_stats->active_targets = eng->targets.size();
    out_stats->max_sources_cap = eng->sources.capacity();
    out_stats->max_targets_cap = eng->targets.capacity();
    return 0;
}

double ns_shannon_entropy(const uint8_t* data, size_t len) {
    if (!data || len == 0u) {
        return 0.0;
    }
    uint64_t counts[256] = {0};
    for (size_t i = 0; i < len; ++i) {
        ++counts[data[i]];
    }
    const double inv_len = 1.0 / static_cast<double>(len);
    double entropy = 0.0;
    for (size_t b = 0; b < 256u; ++b) {
        if (counts[b] != 0u) {
            const double p = static_cast<double>(counts[b]) * inv_len;
            entropy -= p * std::log2(p);
        }
    }
    return (entropy <= 0.0) ? 0.0 : entropy;
}

int ns_shannon_entropy_batch(
    const uint8_t* const* buffers,
    const size_t* lengths,
    size_t count,
    double* out_entropies
) {
    if (count == 0u) {
        return 0;
    }
    if (!buffers || !lengths || !out_entropies) {
        return -1;
    }
    for (size_t i = 0; i < count; ++i) {
        out_entropies[i] = ns_shannon_entropy(buffers[i], lengths[i]);
    }
    return 0;
}

int ns_is_tls_client_hello(const uint8_t* data, size_t len) {
    if (!data || len < 44u) {
        return 0;
    }
    return (data[0] == 0x16u && data[1] == 0x03u && data[2] <= 0x04u && data[5] == 0x01u) ? 1 : 0;
}

} // extern "C"
