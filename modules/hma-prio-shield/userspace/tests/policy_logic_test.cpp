// Host unit & benchmark test for hma_prio_policy.h/c (inline user0 + 2000x2000 + isolated).
#include <cassert>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "hma_prio_uapi.h"

namespace {

constexpr size_t kBitmapWords = (HMA_APP_ID_COUNT + 63U) / 64U;
constexpr uint16_t kInvalidSlot = 0xFFFFU;

struct alignas(64) CallerRow {
    uint32_t caller_uid;
    uint32_t hidden_count;
    uint64_t bits[kBitmapWords];
};

struct UserIndex {
    uint32_t user_id;
    uint32_t has_isolated_union;
    uint16_t slots[HMA_APP_ID_COUNT];
    uint64_t isolated_union_bits[kBitmapWords];
};

struct PolicyTable {
    uint32_t capacity;
    uint32_t caller_count;
    uint32_t extra_user_count;
    uint64_t total_pairs;
    UserIndex user0;
    UserIndex* extra_users[HMA_MAX_EXTRA_USERS];
    std::vector<CallerRow> rows;
};

static inline bool is_app_uid(uint32_t uid) {
    if (uid < HMA_USER_RANGE)
        return uid >= HMA_FIRST_APP_ID && uid < HMA_FIRST_APP_ID + HMA_APP_ID_COUNT;
    if (uid > 0x7FFFFFFFU) return false;
    uint32_t app = uid % HMA_USER_RANGE;
    return app >= HMA_FIRST_APP_ID && app < HMA_FIRST_APP_ID + HMA_APP_ID_COUNT;
}

static PolicyTable* policy_alloc(uint32_t cap) {
    auto* t = new PolicyTable{};
    t->capacity = cap;
    t->user0.user_id = 0;
    memset(t->user0.slots, 0xFF, sizeof(t->user0.slots));
    t->rows.resize(cap);
    return t;
}

static void policy_free(PolicyTable* t) {
    for (uint32_t i = 0; i < t->extra_user_count; ++i) delete t->extra_users[i];
    delete t;
}

static int policy_add_row(PolicyTable* t, uint32_t caller_uid, const uint8_t* bitmap_bytes) {
    if (!is_app_uid(caller_uid)) return -22;
    uint32_t user_id = caller_uid / HMA_USER_RANGE;
    uint32_t app_idx = (caller_uid % HMA_USER_RANGE) - HMA_FIRST_APP_ID;
    UserIndex* uidx = nullptr;
    if (user_id == 0) {
        uidx = &t->user0;
    } else {
        for (uint32_t i = 0; i < t->extra_user_count; ++i)
            if (t->extra_users[i]->user_id == user_id) { uidx = t->extra_users[i]; break; }
        if (!uidx) {
            if (t->extra_user_count >= HMA_MAX_EXTRA_USERS) return -28;
            uidx = new UserIndex{};
            uidx->user_id = user_id;
            memset(uidx->slots, 0xFF, sizeof(uidx->slots));
            t->extra_users[t->extra_user_count++] = uidx;
        }
    }
    uint16_t slot = uidx->slots[app_idx];
    if (slot == kInvalidSlot) {
        if (t->caller_count >= t->capacity) return -28;
        slot = uint16_t(t->caller_count++);
        uidx->slots[app_idx] = slot;
    } else {
        t->total_pairs -= t->rows[slot].hidden_count;
    }
    auto& row = t->rows[slot];
    row.caller_uid = caller_uid;
    memset(row.bits, 0, sizeof(row.bits));
    memcpy(row.bits, bitmap_bytes, HMA_BITMAP_BYTES);
    row.bits[app_idx >> 6] &= ~(1ULL << (app_idx & 63U));
    row.bits[kBitmapWords - 1] &= (1ULL << (HMA_APP_ID_COUNT & 63U)) - 1ULL;
    uint32_t cnt = 0;
    for (size_t w = 0; w < kBitmapWords; ++w) cnt += uint32_t(__builtin_popcountll(row.bits[w]));
    row.hidden_count = cnt;
    t->total_pairs += cnt;
    return 0;
}

static void policy_finalize(PolicyTable* t) {
    t->user0.has_isolated_union = 0;
    memset(t->user0.isolated_union_bits, 0, sizeof(t->user0.isolated_union_bits));
    for (uint32_t u = 0; u < t->extra_user_count; ++u) {
        t->extra_users[u]->has_isolated_union = 0;
        memset(t->extra_users[u]->isolated_union_bits, 0, sizeof(t->extra_users[u]->isolated_union_bits));
    }
    for (uint32_t r = 0; r < t->caller_count; ++r) {
        if (!t->rows[r].hidden_count) continue;
        uint32_t user_id = t->rows[r].caller_uid / HMA_USER_RANGE;
        UserIndex* uidx = (user_id == 0) ? &t->user0 : nullptr;
        if (!uidx) {
            for (uint32_t u = 0; u < t->extra_user_count; ++u)
                if (t->extra_users[u]->user_id == user_id) { uidx = t->extra_users[u]; break; }
        }
        if (!uidx) continue;
        uidx->has_isolated_union = 1;
        for (size_t w = 0; w < kBitmapWords; ++w)
            uidx->isolated_union_bits[w] |= t->rows[r].bits[w];
    }
}

static inline bool policy_is_hidden(const PolicyTable* t, uint32_t caller_uid, uint32_t target_uid) {
    if (!t || !t->caller_count || caller_uid == target_uid) return false;
    uint32_t caller_app_raw, target_app;
    const UserIndex* uidx;
    if (caller_uid < HMA_USER_RANGE && target_uid < HMA_USER_RANGE) {
        target_app = target_uid - HMA_FIRST_APP_ID;
        if (target_app >= HMA_APP_ID_COUNT) return false;
        uidx = &t->user0;
        caller_app_raw = caller_uid;
    } else {
        if (caller_uid > 0x7FFFFFFFU || target_uid > 0x7FFFFFFFU) return false;
        uint32_t caller_user = caller_uid / HMA_USER_RANGE;
        if (caller_user != target_uid / HMA_USER_RANGE) return false;
        target_app = (target_uid % HMA_USER_RANGE) - HMA_FIRST_APP_ID;
        if (target_app >= HMA_APP_ID_COUNT) return false;
        caller_app_raw = caller_uid % HMA_USER_RANGE;
        if (caller_user == 0) uidx = &t->user0;
        else {
            uidx = nullptr;
            for (uint32_t i = 0; i < t->extra_user_count; ++i)
                if (t->extra_users[i]->user_id == caller_user) { uidx = t->extra_users[i]; break; }
            if (!uidx) return false;
        }
    }
    if (caller_app_raw >= HMA_FIRST_APP_ID && caller_app_raw < HMA_FIRST_APP_ID + HMA_APP_ID_COUNT) {
        uint16_t slot = uidx->slots[caller_app_raw - HMA_FIRST_APP_ID];
        if (slot == kInvalidSlot) return false;
        return (t->rows[slot].bits[target_app >> 6] & (1ULL << (target_app & 63U))) != 0;
    }
    if (caller_app_raw >= HMA_ISOLATED_FIRST_ID && caller_app_raw <= HMA_ISOLATED_LAST_ID) {
        return uidx->has_isolated_union &&
               ((uidx->isolated_union_bits[target_app >> 6] & (1ULL << (target_app & 63U))) != 0);
    }
    return false;
}

} // namespace

int main() {
    auto* tbl = policy_alloc(HMA_MAX_CALLERS);
    uint8_t bm[HMA_BITMAP_BYTES]{};
    for (uint32_t i = 0; i < 2000; ++i) bm[i >> 3] |= uint8_t(1U << (i & 7U));

    for (uint32_t c = 0; c < 2000; ++c)
        assert(policy_add_row(tbl, 10000 + c, bm) == 0);
    assert(policy_add_row(tbl, 1010005, bm) == 0);
    policy_finalize(tbl);

    assert(!policy_is_hidden(tbl, 10000, 10000));
    assert(policy_is_hidden(tbl, 10000, 10001));
    assert(!policy_is_hidden(tbl, 10000, 12000));
    assert(!policy_is_hidden(tbl, 12000, 10000));
    assert(!policy_is_hidden(tbl, 0, 10001));
    assert(policy_is_hidden(tbl, 90000, 10000));
    assert(policy_is_hidden(tbl, 99000, 11999));
    assert(!policy_is_hidden(tbl, 99000, 12000));
    assert(!policy_is_hidden(tbl, 99000, 1010000));
    assert(policy_is_hidden(tbl, 1099000, 1010000));
    assert(!policy_is_hidden(tbl, 1099000, 1012000));

    volatile uint64_t hits = 0;
    auto t0 = std::chrono::steady_clock::now();
    for (uint32_t i = 0; i < 1000000; ++i) {
        uint32_t c = (i & 15) == 0 ? (99000 + (i & 63)) : (10000 + (i % 2000));
        uint32_t tg = 10000 + ((i * 7 + 1) % 3000);
        if (policy_is_hidden(tbl, c, tg)) ++hits;
    }
    auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                  std::chrono::steady_clock::now() - t0).count();
    printf("PASS inline-user0 2000x2000 + isolated + 1M lookups in %.2f ms (%.2f ns/lookup, hits=%llu)\n",
           ns / 1e6, double(ns) / 1e6, (unsigned long long)hits);

    policy_free(tbl);
    return 0;
}
