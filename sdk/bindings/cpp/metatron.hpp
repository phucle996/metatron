#pragma once

#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "metatron.h"

namespace metatron {

class Error : public std::runtime_error {
public:
    Error(int32_t code, std::string msg) : std::runtime_error(std::move(msg)), code_(code) {}
    int32_t code() const noexcept { return code_; }

private:
    int32_t code_;
};

struct AuthResult {
    uint32_t ns_id;
    uint32_t perms;
};

struct RateLimitResult {
    bool allowed;
    uint32_t remaining;
    uint64_t retry_after_ms;
};

struct LeaseResult {
    bool acquired;
    uint64_t fencing_token;
};

struct EnqueueResult {
    uint64_t job_id;
    bool dedup_cache_hit;
    std::optional<std::vector<uint8_t>> cached_result;
};

struct LeasedJob {
    uint64_t job_id;
    uint64_t fencing_token;
    uint16_t attempts;
    std::optional<std::vector<uint8_t>> dedup_key;
    std::vector<uint8_t> payload;
};

struct AckResult {
    bool ok;
    bool cache_skipped_pressure;
};

struct BitMaskResult {
    std::vector<uint8_t> previous;
    std::vector<uint8_t> current;
    uint64_t popcount;
};

struct BitOpResult {
    uint64_t byte_len;
    uint64_t popcount;
};

class Client {
public:
    static Client connect(const std::string &addr) {
        MetatronHandle *h = mtr_connect(addr.c_str());
        if (!h) {
            const char *msg = mtr_last_error(nullptr);
            throw Error(MTR_ERR_INTERNAL, msg ? msg : "connect failed");
        }
        return Client(h);
    }

    ~Client() { reset(); }

    Client(const Client &) = delete;
    Client &operator=(const Client &) = delete;

    Client(Client &&other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    Client &operator=(Client &&other) noexcept {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    AuthResult auth(uint32_t ns_id, const std::string &user, const std::string &pass) {
        AuthResult res{};
        check(mtr_auth(handle_, ns_id, user.c_str(), pass.c_str(), &res.ns_id, &res.perms));
        return res;
    }

    void ping() { check(mtr_ping(handle_)); }

    void set(
        std::span<const uint8_t> key,
        std::span<const uint8_t> value,
        uint64_t ttl_ms = 0,
        bool pinned = false
    ) {
        check(mtr_set(
            handle_,
            key.data(),
            key.size(),
            value.data(),
            value.size(),
            ttl_ms,
            pinned ? 1 : 0
        ));
    }

    std::optional<std::vector<uint8_t>> get(std::span<const uint8_t> key) {
        uint8_t found = 0;
        MtrBytes raw{};
        check(mtr_get(handle_, key.data(), key.size(), &found, &raw));
        BytesGuard guard(raw);
        if (!found) {
            return std::nullopt;
        }
        return guard.to_vec();
    }

    bool del(std::span<const uint8_t> key) {
        uint8_t deleted = 0;
        check(mtr_del(handle_, key.data(), key.size(), &deleted));
        return deleted != 0;
    }

    bool cas(
        std::span<const uint8_t> key,
        std::optional<std::span<const uint8_t>> expected,
        std::span<const uint8_t> new_val,
        uint64_t ttl_ms = 0
    ) {
        MtrCasOpts opts{};
        if (expected.has_value()) {
            opts.expected_ptr = expected->data();
            opts.expected_len = expected->size();
            opts.has_expected = 1;
        }
        opts.new_val_ptr = new_val.data();
        opts.new_val_len = new_val.size();
        opts.ttl_ms = ttl_ms;
        uint8_t swapped = 0;
        check(mtr_cas(handle_, key.data(), key.size(), &opts, &swapped));
        return swapped != 0;
    }

    int64_t incr(std::span<const uint8_t> key, int64_t delta, uint64_t ttl_ms = 0) {
        int64_t out = 0;
        check(mtr_incr(handle_, key.data(), key.size(), delta, ttl_ms, &out));
        return out;
    }

    RateLimitResult rate_limit(
        std::span<const uint8_t> key,
        uint32_t limit,
        uint64_t window_ms,
        uint32_t cost = 1
    ) {
        MtrRateLimitResult raw{};
        check(mtr_rate_limit(handle_, key.data(), key.size(), limit, window_ms, cost, &raw));
        return RateLimitResult{raw.allowed != 0, raw.remaining, raw.retry_after_ms};
    }

    LeaseResult lease_acquire(
        std::span<const uint8_t> key,
        std::span<const uint8_t> owner,
        uint64_t ttl_ms
    ) {
        MtrLeaseResult raw{};
        check(mtr_lease_acquire(
            handle_,
            key.data(),
            key.size(),
            owner.data(),
            owner.size(),
            ttl_ms,
            &raw
        ));
        return LeaseResult{raw.acquired != 0, raw.fencing_token};
    }

    LeaseResult lease_renew(
        std::span<const uint8_t> key,
        std::span<const uint8_t> owner,
        uint64_t fencing_token,
        uint64_t ttl_ms
    ) {
        MtrLeaseOpts opts{owner.data(), owner.size(), fencing_token, ttl_ms};
        MtrLeaseResult raw{};
        check(mtr_lease_renew(handle_, key.data(), key.size(), &opts, &raw));
        return LeaseResult{raw.acquired != 0, raw.fencing_token};
    }

    bool lease_release(
        std::span<const uint8_t> key,
        std::span<const uint8_t> owner,
        uint64_t fencing_token
    ) {
        MtrLeaseOpts opts{owner.data(), owner.size(), fencing_token, 0};
        uint8_t released = 0;
        check(mtr_lease_release(handle_, key.data(), key.size(), &opts, &released));
        return released != 0;
    }

    EnqueueResult q_enqueue(
        const std::string &queue,
        std::span<const uint8_t> payload,
        std::optional<std::span<const uint8_t>> dedup_key = std::nullopt,
        uint8_t priority = MTR_PRIORITY_NORMAL,
        uint64_t delay_ms = 0,
        uint16_t max_retries = 3
    ) {
        MtrEnqueueOpts opts{};
        if (dedup_key.has_value()) {
            opts.dedup_ptr = dedup_key->data();
            opts.dedup_len = dedup_key->size();
            opts.has_dedup = 1;
        }
        opts.priority = priority;
        opts.delay_ms = delay_ms;
        opts.max_retries = max_retries;
        opts.payload_ptr = payload.data();
        opts.payload_len = payload.size();

        MtrEnqueueResult raw{};
        check(mtr_q_enqueue(handle_, queue.c_str(), &opts, &raw));
        BytesGuard cached_guard(raw.cached_result);
        EnqueueResult out{};
        out.job_id = raw.job_id;
        out.dedup_cache_hit = raw.dedup_cache_hit != 0;
        if (raw.has_cached_result) {
            out.cached_result = cached_guard.to_vec();
        }
        return out;
    }

    std::optional<LeasedJob> q_lease_job(const std::string &queue, uint64_t visibility_ms) {
        MtrLeaseJobResult raw{};
        check(mtr_q_lease_job(handle_, queue.c_str(), visibility_ms, &raw));
        BytesGuard dedup_guard(raw.dedup_key);
        BytesGuard payload_guard(raw.payload);
        if (!raw.has_job) {
            return std::nullopt;
        }
        LeasedJob job{};
        job.job_id = raw.job_id;
        job.fencing_token = raw.fencing_token;
        job.attempts = raw.attempts;
        if (raw.has_dedup) {
            job.dedup_key = dedup_guard.to_vec();
        }
        job.payload = payload_guard.to_vec();
        return job;
    }

    AckResult q_ack(
        const std::string &queue,
        uint64_t job_id,
        uint64_t fencing_token,
        std::optional<std::span<const uint8_t>> result = std::nullopt,
        uint64_t result_ttl_ms = 0
    ) {
        MtrAckOpts opts{};
        opts.job_id = job_id;
        opts.fencing_token = fencing_token;
        if (result.has_value()) {
            opts.result_ptr = result->data();
            opts.result_len = result->size();
            opts.has_result = 1;
        }
        opts.result_ttl_ms = result_ttl_ms;
        MtrAckResult raw{};
        check(mtr_q_ack(handle_, queue.c_str(), &opts, &raw));
        return AckResult{raw.ok != 0, raw.cache_skipped_pressure != 0};
    }

    bool q_nack(
        const std::string &queue,
        uint64_t job_id,
        uint64_t fencing_token,
        uint64_t requeue_delay_ms = 0
    ) {
        uint8_t ok = 0;
        check(mtr_q_nack(handle_, queue.c_str(), job_id, fencing_token, requeue_delay_ms, &ok));
        return ok != 0;
    }

    bool bit_set(
        std::span<const uint8_t> key,
        uint64_t bit_offset,
        bool value,
        uint64_t ttl_ms = 0,
        bool pinned = false
    ) {
        MtrBitSetOpts opts{bit_offset, value ? uint8_t{1} : uint8_t{0}, ttl_ms, pinned ? uint8_t{1} : uint8_t{0}};
        uint8_t prev = 0;
        check(mtr_bit_set(handle_, key.data(), key.size(), &opts, &prev));
        return prev != 0;
    }

    bool bit_get(std::span<const uint8_t> key, uint64_t bit_offset) {
        uint8_t val = 0;
        check(mtr_bit_get(handle_, key.data(), key.size(), bit_offset, &val));
        return val != 0;
    }

    uint64_t bit_count(std::span<const uint8_t> key, int64_t start_byte = 0, int64_t end_byte = -1) {
        uint64_t count = 0;
        check(mtr_bit_count(handle_, key.data(), key.size(), start_byte, end_byte, &count));
        return count;
    }

    std::optional<uint64_t> bit_pos(
        std::span<const uint8_t> key,
        bool bit,
        int64_t start_byte = 0,
        int64_t end_byte = -1
    ) {
        int64_t pos = -1;
        check(mtr_bit_pos(handle_, key.data(), key.size(), bit ? 1 : 0, start_byte, end_byte, &pos));
        if (pos < 0) return std::nullopt;
        return static_cast<uint64_t>(pos);
    }

    BitMaskResult bit_mask(
        std::span<const uint8_t> key,
        uint32_t byte_offset,
        uint8_t op,
        std::span<const uint8_t> mask,
        uint64_t ttl_ms = 0,
        bool pinned = false
    ) {
        MtrBitMaskOpts opts{byte_offset, op, mask.data(), mask.size(), ttl_ms, pinned ? uint8_t{1} : uint8_t{0}};
        MtrBitMaskResult raw{};
        check(mtr_bit_mask(handle_, key.data(), key.size(), &opts, &raw));
        BytesGuard prev_guard(raw.previous);
        BytesGuard cur_guard(raw.current);
        return BitMaskResult{prev_guard.to_vec(), cur_guard.to_vec(), raw.popcount};
    }

    BitOpResult bit_op(
        uint8_t op,
        std::span<const uint8_t> dst_key,
        const std::vector<std::span<const uint8_t>> &src_keys,
        uint64_t ttl_ms = 0,
        bool pinned = false
    ) {
        std::vector<const uint8_t *> ptrs;
        std::vector<size_t> lens;
        ptrs.reserve(src_keys.size());
        lens.reserve(src_keys.size());
        for (const auto &k : src_keys) {
            ptrs.push_back(k.data());
            lens.push_back(k.size());
        }
        MtrBitOpOpts opts{op, ptrs.data(), lens.data(), src_keys.size(), ttl_ms, pinned ? uint8_t{1} : uint8_t{0}};
        MtrBitOpResult raw{};
        check(mtr_bit_op(handle_, dst_key.data(), dst_key.size(), &opts, &raw));
        return BitOpResult{raw.byte_len, raw.popcount};
    }

    void set_analyze(bool enabled) { mtr_set_analyze(handle_, enabled ? 1 : 0); }
    void set_perf(bool enabled) { mtr_set_perf(handle_, enabled ? 1 : 0); }

    std::optional<std::vector<uint8_t>> last_analyze() const {
        uint8_t has = 0;
        MtrBytes raw{};
        int32_t rc = mtr_last_analyze(handle_, &has, &raw);
        BytesGuard guard(raw);
        if (rc != MTR_OK) {
            const char *msg = mtr_last_error(handle_);
            throw Error(rc, msg ? msg : "mtr_last_analyze failed");
        }
        if (!has) {
            return std::nullopt;
        }
        return guard.to_vec();
    }

private:
    struct BytesGuard {
        MtrBytes bytes;
        explicit BytesGuard(MtrBytes b) noexcept : bytes(b) {}
        ~BytesGuard() { mtr_free_bytes(bytes); }
        std::vector<uint8_t> to_vec() const {
            if (!bytes.ptr || bytes.len == 0) {
                return {};
            }
            return std::vector<uint8_t>(bytes.ptr, bytes.ptr + bytes.len);
        }
    };

    explicit Client(MetatronHandle *h) noexcept : handle_(h) {}

    void reset() noexcept {
        if (handle_) {
            mtr_close(handle_);
            handle_ = nullptr;
        }
    }

    void check(int32_t rc) {
        if (rc != MTR_OK) {
            const char *msg = mtr_last_error(handle_);
            throw Error(rc, msg ? msg : "metatron error");
        }
    }

    MetatronHandle *handle_{nullptr};
};

}  // namespace metatron
