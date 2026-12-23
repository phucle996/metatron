#ifndef METATRON_H
#define METATRON_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MTR_OK 0
#define MTR_ERR_MOVED (-301)
#define MTR_ERR_NOT_LEADER (-307)
#define MTR_ERR_INVALID_ARG (-400)
#define MTR_ERR_AUTH_FAILED (-401)
#define MTR_ERR_PERMISSION_DENIED (-403)
#define MTR_ERR_NOT_FOUND (-404)
#define MTR_ERR_CONFLICT (-409)
#define MTR_ERR_QUOTA_EXCEEDED (-429)
#define MTR_ERR_INTERNAL (-500)
#define MTR_ERR_BUSY (-503)

#define MTR_PRIORITY_HIGH 0
#define MTR_PRIORITY_NORMAL 1
#define MTR_PRIORITY_LOW 2

#define MTR_BITOP_AND 0
#define MTR_BITOP_OR 1
#define MTR_BITOP_XOR 2
#define MTR_BITOP_NOT 3
#define MTR_BITOP_ANDNOT 4

typedef struct MetatronHandle MetatronHandle;
typedef struct MetatronClusterHandle MetatronClusterHandle;

typedef struct MtrBytes {
    uint8_t *ptr;
    size_t len;
    size_t cap;
} MtrBytes;

typedef struct MtrRateLimitResult {
    uint8_t allowed;
    uint32_t remaining;
    uint64_t retry_after_ms;
} MtrRateLimitResult;

typedef struct MtrLeaseResult {
    uint8_t acquired;
    uint64_t fencing_token;
} MtrLeaseResult;

typedef struct MtrCasOpts {
    const uint8_t *expected_ptr;
    size_t expected_len;
    uint8_t has_expected;
    const uint8_t *new_val_ptr;
    size_t new_val_len;
    uint64_t ttl_ms;
} MtrCasOpts;

typedef struct MtrLeaseOpts {
    const uint8_t *owner_ptr;
    size_t owner_len;
    uint64_t fencing_token;
    uint64_t ttl_ms;
} MtrLeaseOpts;

typedef struct MtrEnqueueOpts {
    const uint8_t *dedup_ptr;
    size_t dedup_len;
    uint8_t has_dedup;
    uint8_t priority;
    uint64_t delay_ms;
    uint16_t max_retries;
    const uint8_t *payload_ptr;
    size_t payload_len;
} MtrEnqueueOpts;

typedef struct MtrEnqueueResult {
    uint64_t job_id;
    uint8_t dedup_cache_hit;
    uint8_t has_cached_result;
    MtrBytes cached_result;
} MtrEnqueueResult;

typedef struct MtrLeaseJobResult {
    uint8_t has_job;
    uint64_t job_id;
    uint64_t fencing_token;
    uint16_t attempts;
    uint8_t has_dedup;
    MtrBytes dedup_key;
    MtrBytes payload;
} MtrLeaseJobResult;

typedef struct MtrAckOpts {
    uint64_t job_id;
    uint64_t fencing_token;
    const uint8_t *result_ptr;
    size_t result_len;
    uint8_t has_result;
    uint64_t result_ttl_ms;
} MtrAckOpts;

typedef struct MtrAckResult {
    uint8_t ok;
    uint8_t cache_skipped_pressure;
} MtrAckResult;

typedef struct MtrBitSetOpts {
    uint64_t bit_offset;
    uint8_t value;
    uint64_t ttl_ms;
    uint8_t pinned;
} MtrBitSetOpts;

typedef struct MtrBitMaskOpts {
    uint32_t byte_offset;
    uint8_t op;
    const uint8_t *mask_ptr;
    size_t mask_len;
    uint64_t ttl_ms;
    uint8_t pinned;
} MtrBitMaskOpts;

typedef struct MtrBitMaskResult {
    MtrBytes previous;
    MtrBytes current;
    uint64_t popcount;
} MtrBitMaskResult;

typedef struct MtrBitOpOpts {
    uint8_t op;
    const uint8_t *const *src_ptrs;
    const size_t *src_lens;
    size_t src_count;
    uint64_t ttl_ms;
    uint8_t pinned;
} MtrBitOpOpts;

typedef struct MtrBitOpResult {
    uint64_t byte_len;
    uint64_t popcount;
} MtrBitOpResult;

MetatronHandle *mtr_connect(const char *addr);

int32_t mtr_auth(
    MetatronHandle *h,
    uint32_t ns_id,
    const char *user,
    const char *pass,
    uint32_t *out_ns_id,
    uint32_t *out_perms
);

int32_t mtr_ping(MetatronHandle *h);

int32_t mtr_set(
    MetatronHandle *h,
    const uint8_t *key,
    size_t key_len,
    const uint8_t *val,
    size_t val_len,
    uint64_t ttl_ms,
    uint8_t pinned
);

int32_t mtr_get(
    MetatronHandle *h,
    const uint8_t *key,
    size_t key_len,
    uint8_t *out_found,
    MtrBytes *out_val
);

int32_t mtr_del(
    MetatronHandle *h,
    const uint8_t *key,
    size_t key_len,
    uint8_t *out_deleted
);

int32_t mtr_cas(
    MetatronHandle *h,
    const uint8_t *key,
    size_t key_len,
    const MtrCasOpts *opts,
    uint8_t *out_swapped
);

int32_t mtr_incr(
    MetatronHandle *h,
    const uint8_t *key,
    size_t key_len,
    int64_t delta,
    uint64_t ttl_ms,
    int64_t *out_val
);

int32_t mtr_rate_limit(
    MetatronHandle *h,
    const uint8_t *key,
    size_t key_len,
    uint32_t limit,
    uint64_t window_ms,
    uint32_t cost,
    MtrRateLimitResult *out_res
);

int32_t mtr_lease_acquire(
    MetatronHandle *h,
    const uint8_t *key,
    size_t key_len,
    const uint8_t *owner,
    size_t owner_len,
    uint64_t ttl_ms,
    MtrLeaseResult *out_res
);

int32_t mtr_lease_renew(
    MetatronHandle *h,
    const uint8_t *key,
    size_t key_len,
    const MtrLeaseOpts *opts,
    MtrLeaseResult *out_res
);

int32_t mtr_lease_release(
    MetatronHandle *h,
    const uint8_t *key,
    size_t key_len,
    const MtrLeaseOpts *opts,
    uint8_t *out_released
);

int32_t mtr_q_enqueue(
    MetatronHandle *h,
    const char *queue,
    const MtrEnqueueOpts *opts,
    MtrEnqueueResult *out_res
);

int32_t mtr_q_lease_job(
    MetatronHandle *h,
    const char *queue,
    uint64_t visibility_ms,
    MtrLeaseJobResult *out_res
);

int32_t mtr_q_ack(
    MetatronHandle *h,
    const char *queue,
    const MtrAckOpts *opts,
    MtrAckResult *out_res
);

int32_t mtr_q_nack(
    MetatronHandle *h,
    const char *queue,
    uint64_t job_id,
    uint64_t fencing_token,
    uint64_t requeue_delay_ms,
    uint8_t *out_ok
);

int32_t mtr_bit_set(
    MetatronHandle *h,
    const uint8_t *key,
    size_t key_len,
    const MtrBitSetOpts *opts,
    uint8_t *out_prev
);

int32_t mtr_bit_get(
    MetatronHandle *h,
    const uint8_t *key,
    size_t key_len,
    uint64_t bit_offset,
    uint8_t *out_val
);

int32_t mtr_bit_count(
    MetatronHandle *h,
    const uint8_t *key,
    size_t key_len,
    int64_t start_byte,
    int64_t end_byte,
    uint64_t *out_count
);

int32_t mtr_bit_pos(
    MetatronHandle *h,
    const uint8_t *key,
    size_t key_len,
    uint8_t bit,
    int64_t start_byte,
    int64_t end_byte,
    int64_t *out_pos
);

int32_t mtr_bit_mask(
    MetatronHandle *h,
    const uint8_t *key,
    size_t key_len,
    const MtrBitMaskOpts *opts,
    MtrBitMaskResult *out_res
);

int32_t mtr_bit_op(
    MetatronHandle *h,
    const uint8_t *dst_key,
    size_t dst_key_len,
    const MtrBitOpOpts *opts,
    MtrBitOpResult *out_res
);

void mtr_set_analyze(MetatronHandle *h, uint8_t enabled);
void mtr_set_perf(MetatronHandle *h, uint8_t enabled);

int32_t mtr_last_analyze(
    const MetatronHandle *h,
    uint8_t *out_has,
    MtrBytes *out_bytes
);

void mtr_free_bytes(MtrBytes bytes);
const char *mtr_last_error(const MetatronHandle *h);
void mtr_close(MetatronHandle *h);

/* Smart Cluster Client (auto-routing, auto-redirect on MOVED/NOT_LEADER, auto-failover) */
MetatronClusterHandle *mtr_cluster_connect(
    const char *seeds_csv,
    uint32_t ns_id,
    const char *user,
    const char *pass
);
void mtr_cluster_set_read_replica(MetatronClusterHandle *h, uint8_t enabled);
int32_t mtr_cluster_get(
    MetatronClusterHandle *h,
    const uint8_t *key,
    size_t key_len,
    uint8_t *out_found,
    MtrBytes *out_val
);
int32_t mtr_cluster_set(
    MetatronClusterHandle *h,
    const uint8_t *key,
    size_t key_len,
    const uint8_t *val,
    size_t val_len,
    uint64_t ttl_ms,
    uint8_t pinned
);
int32_t mtr_cluster_del(
    MetatronClusterHandle *h,
    const uint8_t *key,
    size_t key_len,
    uint8_t *out_deleted
);
const char *mtr_cluster_last_error(const MetatronClusterHandle *h);
void mtr_cluster_close(MetatronClusterHandle *h);

#ifdef __cplusplus
}
#endif

#endif
