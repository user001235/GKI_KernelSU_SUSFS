// SPDX-License-Identifier: GPL-2.0
/*
 * hma_prio_sync.cpp - Zero-dependency HMA-OSS HMU4 -> hma_prio_shield.ko sync daemon.
 *
 * Implements a strict 2-way verified handoff with HMA-OSS:
 *   1. In --daemon mode, retries initial Generic Netlink connect with backoff
 *      instead of exiting if the .ko loads slightly late.
 *   2. Holds a kernel-enforced fcntl(F_WRLCK) lease on uid_scope/daemon.lock
 *      for the entire daemon lifetime. Even on SIGKILL/OOM crash, the kernel
 *      auto-releases the lock so HMA-OSS detects dead daemon immediately.
 *   3. Only syncs when uid_scope/kernel_offload == "1"; otherwise clears kernel
 *      policy and writes "OFF\n" to kernel_ack (checking write success!).
 *   4. Validates strict "OFF", summary callers count, duplicate UID rejection,
 *      every HMU4 file (magic, owner, CRC32, popcount), and ALL 4 kretprobes
 *      (HMA_HOOKS_ALL == 0xf) before writing kernel_ack.
 */

#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <poll.h>
#include <string>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_set>
#include <vector>

#ifdef __ANDROID__
#include <sys/system_properties.h>
#endif

#include "hma_prio_uapi.h"

namespace {

constexpr size_t kHmu4FrameSize = 16 + HMA_BITMAP_BYTES; /* 1266 bytes */
constexpr uint32_t kHmu4Magic   = 0x484d5534u;

volatile sig_atomic_t g_stop = 0;
volatile sig_atomic_t g_resync = 0;

void onSignal(int sig) {
    if (sig == SIGHUP) g_resync = 1;
    else g_stop = 1;
}

uint32_t readBe32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8)  | uint32_t(p[3]);
}

uint32_t crc32(const uint8_t* data, size_t len) {
    static constexpr auto tables = [] {
        std::array<std::array<uint32_t, 256>, 4> t{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t v = i;
            for (unsigned b = 0; b < 8; ++b)
                v = (v >> 1) ^ (0xedb88320u & (0u - (v & 1u)));
            t[0][i] = v;
        }
        for (size_t s = 1; s < 4; ++s) {
            for (uint32_t i = 0; i < 256; ++i) {
                const uint32_t prev = t[s - 1][i];
                t[s][i] = (prev >> 8) ^ t[0][prev & 0xffu];
            }
        }
        return t;
    }();
    uint32_t val = 0xffffffffu;
    size_t i = 0;
    for (; i + 4 <= len; i += 4) {
        uint32_t w;
        memcpy(&w, data + i, sizeof(w));
        val ^= w;
        val = tables[3][val & 0xffu] ^ tables[2][(val >> 8) & 0xffu] ^
              tables[1][(val >> 16) & 0xffu] ^ tables[0][val >> 24];
    }
    for (; i < len; ++i)
        val = (val >> 8) ^ tables[0][(val ^ data[i]) & 0xffu];
    return ~val;
}

uint32_t popcountBitmap(const uint8_t* bits) {
    uint32_t n = 0;
    size_t i = 0;
    for (; i + 8 <= HMA_BITMAP_BYTES; i += 8) {
        uint64_t w;
        memcpy(&w, bits + i, sizeof(w));
        n += uint32_t(__builtin_popcountll(w));
    }
    for (; i < HMA_BITMAP_BYTES; ++i)
        n += uint32_t(__builtin_popcount(unsigned(bits[i])));
    return n;
}

bool isAppUid(uint32_t uid) {
    const uint32_t app = uid % HMA_USER_RANGE;
    return uid <= 0x7fffffffu && app >= HMA_FIRST_APP_ID &&
           app < HMA_FIRST_APP_ID + HMA_APP_ID_COUNT;
}

bool isConfigDirName(const char* name) {
    constexpr char prefix[] = "hide_my_applist";
    constexpr size_t plen = sizeof(prefix) - 1;
    if (strncmp(name, prefix, plen) != 0) return false;
    if (!name[plen]) return true;
    if (name[plen] != '_' || !name[plen + 1]) return false;
    for (const char* p = name + plen + 1; *p; ++p) {
        const char c = *p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')))
            return false;
    }
    return true;
}

ssize_t readFileAll(int fd, void* buf, size_t cap) {
    auto* out = static_cast<uint8_t*>(buf);
    size_t total = 0;
    while (total < cap) {
        const ssize_t n = read(fd, out + total, cap - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) break;
        total += size_t(n);
    }
    return ssize_t(total);
}

bool atomicWriteFile(const std::string& path, const std::string& content) {
    const std::string tmp = path + ".next";
    const int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (fd < 0) return false;
    const char* p = content.data();
    size_t left = content.size();
    while (left > 0) {
        const ssize_t n = write(fd, p, left);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            unlink(tmp.c_str());
            return false;
        }
        if (n == 0) {
            close(fd);
            unlink(tmp.c_str());
            errno = EIO;
            return false;
        }
        p += n;
        left -= size_t(n);
    }
    fchmod(fd, 0644);
    if (close(fd) != 0) {
        unlink(tmp.c_str());
        return false;
    }
    if (rename(tmp.c_str(), path.c_str()) != 0) {
        unlink(tmp.c_str());
        return false;
    }
    return true;
}

/* Kernel-enforced liveness lease via fcntl(F_WRLCK) on uid_scope/daemon.lock */
class DaemonLease {
    int fd_ = -1;
    std::string path_;
public:
    ~DaemonLease() { release(); }
    bool held() const { return fd_ >= 0; }
    void release() {
        if (fd_ >= 0) { close(fd_); fd_ = -1; }
        path_.clear();
    }
    bool ensure(const std::string& scopeDir) {
        const std::string want = scopeDir + "/daemon.lock";
        if (fd_ >= 0 && path_ == want) return true;
        release();
        int fd = open(want.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0644);
        if (fd < 0) return false;
        fchmod(fd, 0644);
        flock fl{};
        fl.l_type = F_WRLCK;
        fl.l_whence = SEEK_SET;
        fl.l_start = 0;
        fl.l_len = 0; /* entire file */
        if (fcntl(fd, F_SETLK, &fl) != 0) {
            close(fd);
            return false;
        }
        fd_ = fd;
        path_ = want;
        return true;
    }
};

bool isExactOff(const char* buf, size_t len) {
    size_t s = 0;
    while (s < len && (buf[s] == ' ' || buf[s] == '\t' || buf[s] == '\r' || buf[s] == '\n')) ++s;
    if (s + 3 > len || memcmp(buf + s, "OFF", 3) != 0) return false;
    s += 3;
    while (s < len && (buf[s] == ' ' || buf[s] == '\t' || buf[s] == '\r' || buf[s] == '\n')) ++s;
    return s == len;
}

bool readBootId(std::string& out) {
    const int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[64]{};
    const ssize_t n = readFileAll(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return false;
    size_t s = 0;
    while (s < size_t(n) && (buf[s] == ' ' || buf[s] == '\t' || buf[s] == '\r' || buf[s] == '\n')) ++s;
    size_t e = s;
    while (e < size_t(n) && buf[e] != ' ' && buf[e] != '\t' && buf[e] != '\r' && buf[e] != '\n') ++e;
    if (e == s) return false;
    out.assign(buf + s, e - s);
    return true;
}

bool isKernelOffloadRequested(const std::string& scopeDir) {
    const int fd = open((scopeDir + "/kernel_offload").c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    char buf[16]{};
    const ssize_t n = readFileAll(fd, buf, sizeof(buf) - 1);
    close(fd);
    return n > 0 && buf[0] == '1';
}

bool parseSummaryCallers(int genDirFd, uint32_t& outCallers) {
    const int fd = openat(genDirFd, "summary", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    char buf[512]{};
    const ssize_t n = readFileAll(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';

    const char* p = buf;
    while (*p) {
        const char* nl = strchr(p, '\n');
        const size_t len = nl ? size_t(nl - p) : strlen(p);
        if (len > 8 && strncmp(p, "callers=", 8) == 0) {
            char* end = nullptr;
            const unsigned long val = strtoul(p + 8, &end, 10);
            if (end == p + 8) return false;
            if (*end != '\0' && *end != '\n' && *end != '\r') return false;
            if (val > HMA_MAX_CALLERS) return false;
            outCallers = uint32_t(val);
            return true;
        }
        p = nl ? (nl + 1) : (p + len);
    }
    return false;
}

std::string findActiveHmaDir(const char* miscRoot = "/data/misc") {
    DIR* dir = opendir(miscRoot);
    if (!dir) return {};
    std::string best;
    int64_t bestMs = -1;
    while (auto* ent = readdir(dir)) {
        if (!isConfigDirName(ent->d_name)) continue;
        std::string cfg = std::string(miscRoot) + "/" + ent->d_name + "/config.json";
        struct stat st{};
        if (lstat(cfg.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) continue;
        const int64_t ms = int64_t(st.st_mtim.tv_sec) * 1000 + st.st_mtim.tv_nsec / 1000000;
        if (best.empty() || ms > bestMs || (ms == bestMs && strcmp(ent->d_name, best.c_str()) > 0)) {
            best = ent->d_name;
            bestMs = ms;
        }
    }
    closedir(dir);
    return best.empty() ? std::string() : (std::string(miscRoot) + "/" + best);
}

struct CallerRow {
    uint32_t callerUid;
    std::array<uint8_t, HMA_BITMAP_BYTES> bits;
};

struct KernelStatus {
    bool enabled = false;
    uint8_t isolatedMode = HMA_ISOLATED_OFF;
    uint32_t hooksMask = 0;
    uint32_t callerCount = 0;
    uint32_t maxCallers = 0;
    uint64_t hiddenPairs = 0;
    uint64_t hitGet = 0;
    uint64_t hitSet = 0;
    uint64_t hitIo = 0;
    bool missedAvailable = false;
    uint32_t missed[4]{};
    std::string generation;
};

class GenlClient {
    int sock_ = -1;
    uint16_t familyId_ = 0;
    uint32_t seq_ = 1;

    struct MsgBuf {
        alignas(4) uint8_t data[64 * 1024];
        size_t len = 0;
    };

    static void appendAttr(MsgBuf& buf, uint16_t type, const void* payload, size_t plen) {
        auto* nla = reinterpret_cast<nlattr*>(buf.data + buf.len);
        nla->nla_type = type;
        nla->nla_len = uint16_t(NLA_HDRLEN + plen);
        if (plen > 0) memcpy(buf.data + buf.len + NLA_HDRLEN, payload, plen);
        buf.len += NLA_ALIGN(NLA_HDRLEN + plen);
    }

    bool transact(uint16_t nlType, uint8_t cmd, uint8_t ver,
                  const std::vector<std::pair<uint16_t, std::vector<uint8_t>>>& attrs,
                  MsgBuf* replyOut = nullptr) {
        MsgBuf req{};
        const uint32_t reqSeq = seq_++;
        auto* nlh = reinterpret_cast<nlmsghdr*>(req.data);
        nlh->nlmsg_type = nlType;
        nlh->nlmsg_flags = replyOut ? NLM_F_REQUEST : (NLM_F_REQUEST | NLM_F_ACK);
        nlh->nlmsg_seq = reqSeq;
        nlh->nlmsg_pid = 0;
        auto* genl = reinterpret_cast<genlmsghdr*>(req.data + NLMSG_HDRLEN);
        genl->cmd = cmd;
        genl->version = ver;
        genl->reserved = 0;
        req.len = NLMSG_HDRLEN + GENL_HDRLEN;

        for (const auto& kv : attrs)
            appendAttr(req, kv.first, kv.second.data(), kv.second.size());

        nlh->nlmsg_len = uint32_t(req.len);

        sockaddr_nl dst{};
        dst.nl_family = AF_NETLINK;
        if (sendto(sock_, req.data, req.len, 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) != ssize_t(req.len))
            return false;

        MsgBuf rx{};
        for (;;) {
            sockaddr_nl peer{};
            socklen_t peerLen = sizeof(peer);
            ssize_t n = recvfrom(sock_, rx.data, sizeof(rx.data), MSG_TRUNC,
                                 reinterpret_cast<sockaddr*>(&peer), &peerLen);
            if (n < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            if (n == 0 || size_t(n) > sizeof(rx.data) || peerLen != sizeof(peer) ||
                peer.nl_family != AF_NETLINK || peer.nl_pid != 0) return false;
            for (auto* h = reinterpret_cast<nlmsghdr*>(rx.data);
                 n >= ssize_t(NLMSG_HDRLEN) && NLMSG_OK(h, size_t(n)); h = NLMSG_NEXT(h, n)) {
                if (h->nlmsg_seq != reqSeq) continue;
                if (h->nlmsg_type == NLMSG_ERROR) {
                    if (h->nlmsg_len < NLMSG_LENGTH(sizeof(nlmsgerr))) return false;
                    auto* err = reinterpret_cast<nlmsgerr*>(NLMSG_DATA(h));
                    if (err->error == 0) return replyOut == nullptr;
                    if (err->error < -4095 || err->error > 0) return false;
                    errno = -err->error;
                    return false;
                }
                if (replyOut) {
                    if (h->nlmsg_type != nlType || h->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN) return false;
                    memcpy(replyOut->data, h, h->nlmsg_len);
                    replyOut->len = h->nlmsg_len;
                    return true;
                }
            }
        }
    }

    template <typename T>
    static std::vector<uint8_t> packPod(const T& v) {
        std::vector<uint8_t> b(sizeof(T));
        memcpy(b.data(), &v, sizeof(T));
        return b;
    }

    static std::vector<uint8_t> packStr(const std::string& s) {
        std::vector<uint8_t> b(s.size() + 1);
        memcpy(b.data(), s.c_str(), s.size() + 1);
        return b;
    }

    static bool parseAttrs(const MsgBuf& msg, std::array<const nlattr*, HMA_PRIO_ATTR_MAX + 1>& out) {
        out.fill(nullptr);
        if (msg.len < NLMSG_HDRLEN + GENL_HDRLEN) return false;
        size_t off = NLMSG_HDRLEN + GENL_HDRLEN;
        while (off + NLA_HDRLEN <= msg.len) {
            const auto* nla = reinterpret_cast<const nlattr*>(msg.data + off);
            if (nla->nla_len < NLA_HDRLEN || off + nla->nla_len > msg.len) return false;
            const uint16_t t = nla->nla_type & NLA_TYPE_MASK;
            if (t <= HMA_PRIO_ATTR_MAX) out[t] = nla;
            off += NLA_ALIGN(nla->nla_len);
        }
        return off == msg.len;
    }

public:
    ~GenlClient() { disconnect(); }
    void disconnect() {
        if (sock_ >= 0) { close(sock_); sock_ = -1; }
        familyId_ = 0;
    }
    bool connected() const { return sock_ >= 0 && familyId_ != 0; }

    bool connect() {
        disconnect();
        sock_ = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
        if (sock_ < 0) return false;
        sockaddr_nl local{};
        local.nl_family = AF_NETLINK;
        if (bind(sock_, reinterpret_cast<sockaddr*>(&local), sizeof(local)) < 0) {
            disconnect();
            return false;
        }
        timeval tv{5, 0};
        setsockopt(sock_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(sock_, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        MsgBuf reply{};
        if (!transact(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1,
                      {{CTRL_ATTR_FAMILY_NAME, packStr(HMA_PRIO_GENL_NAME)}}, &reply)) {
            disconnect();
            return false;
        }

        size_t off = NLMSG_HDRLEN + GENL_HDRLEN;
        while (off + NLA_HDRLEN <= reply.len) {
            const auto* nla = reinterpret_cast<const nlattr*>(reply.data + off);
            if (nla->nla_len < NLA_HDRLEN || off + nla->nla_len > reply.len) break;
            if ((nla->nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID &&
                nla->nla_len >= NLA_HDRLEN + sizeof(uint16_t)) {
                memcpy(&familyId_, reinterpret_cast<const uint8_t*>(nla) + NLA_HDRLEN, sizeof(familyId_));
                if (familyId_ != 0) return true;
            }
            off += NLA_ALIGN(nla->nla_len);
        }
        disconnect();
        return false;
    }

    bool pushPolicy(const std::string& gen, const std::vector<CallerRow>& rows, uint8_t isolatedMode) {
        if (rows.empty()) return clearPolicy();
        if (rows.size() > HMA_MAX_CALLERS) return false;
        const uint32_t expected = uint32_t(rows.size());
        MsgBuf reply{};
        if (!transact(familyId_, HMA_PRIO_CMD_BEGIN, HMA_PRIO_GENL_VERSION,
                      {{HMA_PRIO_ATTR_EXPECTED_ROWS, packPod(expected)},
                       {HMA_PRIO_ATTR_GEN_STR, packStr(gen)},
                       {HMA_PRIO_ATTR_ISOLATED_MODE, packPod(isolatedMode)}},
                      &reply))
            return false;

        std::array<const nlattr*, HMA_PRIO_ATTR_MAX + 1> attrs{};
        if (!parseAttrs(reply, attrs) || !attrs[HMA_PRIO_ATTR_TX_ID] ||
            attrs[HMA_PRIO_ATTR_TX_ID]->nla_len != NLA_HDRLEN + sizeof(uint32_t)) return false;
        uint32_t txId = 0;
        memcpy(&txId, reinterpret_cast<const uint8_t*>(attrs[HMA_PRIO_ATTR_TX_ID]) + NLA_HDRLEN, sizeof(txId));

        std::vector<uint8_t> blob;
        blob.reserve(HMA_MAX_ROWS_PER_MSG * HMA_ROW_WIRE_BYTES);
        size_t idx = 0;
        while (idx < expected) {
            const size_t batch = std::min<size_t>(HMA_MAX_ROWS_PER_MSG, expected - idx);
            blob.resize(batch * HMA_ROW_WIRE_BYTES);
            for (size_t i = 0; i < batch; ++i) {
                uint8_t* dst = blob.data() + i * HMA_ROW_WIRE_BYTES;
                memcpy(dst, &rows[idx + i].callerUid, sizeof(uint32_t));
                memcpy(dst + sizeof(uint32_t), rows[idx + i].bits.data(), HMA_BITMAP_BYTES);
            }
            if (!transact(familyId_, HMA_PRIO_CMD_ADD_ROWS, HMA_PRIO_GENL_VERSION,
                          {{HMA_PRIO_ATTR_TX_ID, packPod(txId)},
                           {HMA_PRIO_ATTR_ROWS_BLOB, blob}}))
                return false;
            idx += batch;
        }
        return transact(familyId_, HMA_PRIO_CMD_COMMIT, HMA_PRIO_GENL_VERSION,
                        {{HMA_PRIO_ATTR_TX_ID, packPod(txId)}});
    }

    bool clearPolicy() {
        return transact(familyId_, HMA_PRIO_CMD_CLEAR, HMA_PRIO_GENL_VERSION, {});
    }

    bool queryStatus(KernelStatus& out) {
        MsgBuf reply{};
        if (!transact(familyId_, HMA_PRIO_CMD_STATUS, HMA_PRIO_GENL_VERSION, {}, &reply))
            return false;
        std::array<const nlattr*, HMA_PRIO_ATTR_MAX + 1> a{};
        if (!parseAttrs(reply, a)) return false;
        auto getU8 = [&](int id) -> uint8_t {
            uint8_t v = 0;
            if (a[id] && a[id]->nla_len >= NLA_HDRLEN + 1)
                memcpy(&v, reinterpret_cast<const uint8_t*>(a[id]) + NLA_HDRLEN, 1);
            return v;
        };
        auto getU32 = [&](int id) -> uint32_t {
            uint32_t v = 0;
            if (a[id] && a[id]->nla_len >= NLA_HDRLEN + 4)
                memcpy(&v, reinterpret_cast<const uint8_t*>(a[id]) + NLA_HDRLEN, 4);
            return v;
        };
        auto getU64 = [&](int id) -> uint64_t {
            uint64_t v = 0;
            if (a[id] && a[id]->nla_len >= NLA_HDRLEN + 8)
                memcpy(&v, reinterpret_cast<const uint8_t*>(a[id]) + NLA_HDRLEN, 8);
            return v;
        };
        out.enabled = getU8(HMA_PRIO_ATTR_ENABLED) != 0;
        out.isolatedMode = getU8(HMA_PRIO_ATTR_ISOLATED_MODE);
        out.hooksMask = getU32(HMA_PRIO_ATTR_HOOKS_MASK);
        out.callerCount = getU32(HMA_PRIO_ATTR_CALLER_COUNT);
        out.maxCallers = getU32(HMA_PRIO_ATTR_MAX_CALLERS);
        out.hiddenPairs = getU64(HMA_PRIO_ATTR_HIDDEN_PAIRS);
        out.hitGet = getU64(HMA_PRIO_ATTR_HIT_GETPRIO);
        out.hitSet = getU64(HMA_PRIO_ATTR_HIT_SETPRIO);
        out.hitIo = getU64(HMA_PRIO_ATTR_HIT_IOPRIO);
        const auto* misses = a[HMA_PRIO_ATTR_MISSED];
        out.missedAvailable = misses && misses->nla_len == NLA_HDRLEN + sizeof(out.missed);
        if (out.missedAvailable)
            memcpy(out.missed, reinterpret_cast<const uint8_t*>(misses) + NLA_HDRLEN, sizeof(out.missed));
        out.generation.clear();
        if (const auto* attr = a[HMA_PRIO_ATTR_GEN_STR]) {
            const auto* gen = reinterpret_cast<const char*>(attr) + NLA_HDRLEN;
            const size_t len = attr->nla_len - NLA_HDRLEN;
            if (!len || gen[len - 1] != 0 || memchr(gen, 0, len - 1)) return false;
            out.generation.assign(gen, len - 1);
        }
        return true;
    }

    bool printStatus() {
        KernelStatus st{};
        if (!queryStatus(st)) return false;
        printf("hma_prio_shield status:\n");
        printf("  enabled      : %s\n", st.enabled ? "yes" : "no");
        printf("  isolated_mode: %s\n", st.isolatedMode == HMA_ISOLATED_UNION ? "union" : "off");
        printf("  generation   : %s\n", st.generation.empty() ? "(none)" : st.generation.c_str());
        printf("  hooks        : 0x%x (getprio=%d setprio=%d ioprio_get=%d ioprio_set=%d)\n",
               st.hooksMask,
               (st.hooksMask & HMA_HOOK_GETPRIO) ? 1 : 0,
               (st.hooksMask & HMA_HOOK_SETPRIO) ? 1 : 0,
               (st.hooksMask & HMA_HOOK_IOPRIO_GET) ? 1 : 0,
               (st.hooksMask & HMA_HOOK_IOPRIO_SET) ? 1 : 0);
        if (st.missedAvailable)
            printf("  nmissed      : getprio=%u setprio=%u ioprio_get=%u ioprio_set=%u\n",
                   st.missed[0], st.missed[1], st.missed[2], st.missed[3]);
        else
            printf("  nmissed      : unavailable\n");
        printf("  callers      : %u / %u\n", st.callerCount, st.maxCallers);
        printf("  hidden_pairs : %llu\n", (unsigned long long)st.hiddenPairs);
        printf("  hits         : getprio=%llu setprio=%llu ioprio=%llu\n",
               (unsigned long long)st.hitGet,
               (unsigned long long)st.hitSet,
               (unsigned long long)st.hitIo);
        return true;
    }
};

struct SnapshotInfo {
    std::string bootId;
    std::string serverStart;
    std::string generation;
    std::vector<CallerRow> rows;
    bool disabled = false;
    bool unchanged = false;
};

bool loadSnapshot(const std::string& hmaDir, const std::string& lastGen, SnapshotInfo& out) {
    out = {};
    const std::string scopeDir = hmaDir + "/uid_scope";

    /* Respect HMA-OSS kernel_offload switch: only take over when explicitly set to 1 */
    if (!isKernelOffloadRequested(scopeDir)) {
        out.disabled = true;
        return true;
    }

    const int activeFd = open((scopeDir + "/active").c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (activeFd < 0) return false;
    char buf[192]{};
    const ssize_t n = readFileAll(activeFd, buf, sizeof(buf) - 1);
    close(activeFd);
    if (n <= 0) return false;
    buf[n] = '\0';

    if (isExactOff(buf, size_t(n))) {
        out.disabled = true;
        return true;
    }

    char policyBoot[48]{}, policySrv[32]{}, gen[64]{}, extra[2]{};
    if (sscanf(buf, "%47s %31s %63s %1s", policyBoot, policySrv, gen, extra) != 3) return false;
    if (gen[0] != 'g' || !gen[1]) return false;

    std::string curBoot;
    if (readBootId(curBoot) && curBoot != policyBoot) return false;

#ifdef __ANDROID__
    char srvProp[PROP_VALUE_MAX]{};
    if (__system_property_get("sys.system_server.start_count", srvProp) > 0 &&
        strcmp(srvProp, policySrv) != 0)
        return false;
#endif

    out.bootId = policyBoot;
    out.serverStart = policySrv;
    out.generation = gen;

    if (!lastGen.empty() && lastGen == gen) {
        out.unchanged = true;
        return true;
    }

    const std::string genDir = scopeDir + "/" + gen;
    DIR* dir = opendir(genDir.c_str());
    if (!dir) return false;

    uint32_t expectedCallers = 0;
    if (!parseSummaryCallers(dirfd(dir), expectedCallers)) {
        closedir(dir);
        fprintf(stderr, "hma_prio_sync: aborting gen=%s (invalid or oversized summary)\n", gen);
        return false;
    }
    if (expectedCallers > 0) out.rows.reserve(expectedCallers);

    std::unordered_set<uint32_t> seenUids;
    seenUids.reserve(expectedCallers);

    bool ok = true;
    while (auto* ent = readdir(dir)) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0 ||
            strcmp(ent->d_name, "summary") == 0)
            continue;
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        char* end = nullptr;
        const unsigned long uidVal = strtoul(ent->d_name, &end, 10);
        if (!end || *end != '\0') continue;
        if (uidVal > 0x7fffffffUL || !isAppUid(uint32_t(uidVal))) { ok = false; break; }
        if (!seenUids.insert(uint32_t(uidVal)).second) {
            fprintf(stderr, "hma_prio_sync: duplicate UID %lu in gen=%s; aborting\n", uidVal, gen);
            ok = false;
            break;
        }

        const int fd = openat(dirfd(dir), ent->d_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) { ok = false; break; }
        uint8_t frame[kHmu4FrameSize + 1]{};
        const ssize_t rn = readFileAll(fd, frame, sizeof(frame));
        close(fd);
        if (rn != ssize_t(kHmu4FrameSize)) { ok = false; break; }

        const uint32_t magic = readBe32(frame);
        const uint32_t owner = readBe32(frame + 4);
        const uint32_t count = readBe32(frame + 8);
        const uint32_t storedCrc = readBe32(frame + kHmu4FrameSize - 4);
        if (magic != kHmu4Magic || owner != uint32_t(uidVal) ||
            storedCrc != crc32(frame, kHmu4FrameSize - 4) ||
            count == 0 || count >= HMA_APP_ID_COUNT ||
            popcountBitmap(frame + 12) != count) {
            fprintf(stderr, "hma_prio_sync: corrupt HMU4 file %s in gen=%s; keeping previous policy\n",
                    ent->d_name, gen);
            ok = false;
            break;
        }
        if (out.rows.size() >= HMA_MAX_CALLERS) { ok = false; break; }
        CallerRow row{};
        row.callerUid = owner;
        memcpy(row.bits.data(), frame + 12, HMA_BITMAP_BYTES);
        out.rows.push_back(row);
    }
    closedir(dir);

    if (!ok || out.rows.size() != expectedCallers) {
        fprintf(stderr, "hma_prio_sync: snapshot verification failed (got=%zu expected=%u); aborting\n",
                out.rows.size(), expectedCallers);
        out.rows.clear();
        return false;
    }
    return true;
}

void revokeAck(const std::string& ackPath, const char* content, DaemonLease* lease) {
    if (atomicWriteFile(ackPath, content)) return;
    if (unlink(ackPath.c_str()) == 0 || errno == ENOENT) return;
    /* Directory read-only/unwritable: drop daemon.lock so HMA immediately sees KO_DAEMON_DEAD */
    if (lease) lease->release();
}

void rollbackKernel(GenlClient& nl, const std::string& ackPath, DaemonLease* lease, std::string& lastGen) {
    /* Kernel state is dirty/unknown until clearPolicy succeeds: never leave lastGen == "OFF" */
    lastGen.clear();
    if (!nl.clearPolicy()) {
        if (nl.connect()) nl.clearPolicy();
    }
    revokeAck(ackPath, "ERROR\n", lease);
}

int syncOnce(GenlClient& nl, std::string& lastGen, uint8_t isolatedMode, DaemonLease* lease = nullptr) {
    const std::string hmaDir = findActiveHmaDir();
    if (hmaDir.empty()) return 1;
    const std::string scopeDir = hmaDir + "/uid_scope";
    const std::string ackPath = scopeDir + "/kernel_ack";
    if (lease && !lease->ensure(scopeDir)) {
        fprintf(stderr, "hma_prio_sync: failed to acquire exclusive daemon.lock (another instance active)\n");
        return -1;
    }

    SnapshotInfo snap{};
    if (!loadSnapshot(hmaDir, lastGen, snap)) {
        if (lastGen.empty() || lastGen == "OFF") atomicWriteFile(ackPath, "ERROR\n");
        return 1;
    }
    if (snap.unchanged) return 0;

    if (snap.disabled) {
        if (lastGen != "OFF") {
            if (!nl.clearPolicy()) return -1;
            if (!atomicWriteFile(ackPath, "OFF\n")) return -1;
            lastGen = "OFF";
            printf("hma_prio_sync: policy cleared (offload disabled or UID filter OFF)\n");
            fflush(stdout);
        }
        return 0;
    }

    /* Pre-flight: verify all 4 kretprobes (0xf) BEFORE pushing any policy */
    KernelStatus pre{};
    if (!nl.queryStatus(pre) || (pre.hooksMask & HMA_HOOKS_ALL) != HMA_HOOKS_ALL) {
        rollbackKernel(nl, ackPath, lease, lastGen);
        return -1;
    }

    lastGen.clear();
    if (!nl.pushPolicy(snap.generation, snap.rows, isolatedMode)) {
        rollbackKernel(nl, ackPath, lease, lastGen);
        return -1;
    }

    /* Post-commit verify: rollback (clearPolicy + reconnect retry) if verification fails */
    KernelStatus st{};
    if (!nl.queryStatus(st) ||
        (st.hooksMask & HMA_HOOKS_ALL) != HMA_HOOKS_ALL ||
        (!snap.rows.empty() && (!st.enabled || st.generation != snap.generation ||
                                st.callerCount != snap.rows.size() ||
                                st.isolatedMode != isolatedMode))) {
        rollbackKernel(nl, ackPath, lease, lastGen);
        return -1;
    }

    char ackLine[256];
    snprintf(ackLine, sizeof(ackLine), "%s %s %s %u 0x%x %u\n",
             snap.bootId.c_str(), snap.serverStart.c_str(), snap.generation.c_str(),
             st.callerCount, st.hooksMask, unsigned(st.isolatedMode));
    /* Fail closed: rollback kernel policy AND revoke/unlink stale kernel_ack (or drop lease) */
    if (!atomicWriteFile(ackPath, ackLine)) {
        fprintf(stderr, "hma_prio_sync: failed to write %s (errno=%d); rolling back kernel policy\n",
                ackPath.c_str(), errno);
        rollbackKernel(nl, ackPath, lease, lastGen);
        return -1;
    }

    lastGen = snap.generation;
    printf("hma_prio_sync: synced & verified gen=%s callers=%u hooks=0x%x isolated=%s\n",
           snap.generation.c_str(), st.callerCount, st.hooksMask,
           isolatedMode == HMA_ISOLATED_UNION ? "union" : "off");
    fflush(stdout);
    return 0;
}

void closeInheritedFds() {
    if (DIR* d = opendir("/proc/self/fd")) {
        const int dfd = dirfd(d);
        while (auto* ent = readdir(d)) {
            if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
            const int fd = atoi(ent->d_name);
            if (fd >= 3 && fd != dfd) close(fd);
        }
        closedir(d);
        return;
    }
    const long maxFd = std::min<long>(sysconf(_SC_OPEN_MAX), 1024);
    for (int fd = 3; fd < maxFd; ++fd) close(fd);
}

int runDaemon(uint8_t isolatedMode) {
    closeInheritedFds();
    signal(SIGTERM, onSignal);
    signal(SIGINT, onSignal);
    signal(SIGHUP, onSignal);

    GenlClient nl;
    DaemonLease lease;

    const int ifd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    if (ifd < 0) return 1;

    int wdMisc = inotify_add_watch(ifd, "/data/misc", IN_CREATE | IN_MOVED_TO);
    int wdScope = -1;
    std::string watchedScopeDir;
    std::string lastGen;

    constexpr int kRetryScheduleMs[] = {1000, 2000, 5000, 10000};
    size_t failStreak = 0;

    auto ensureScopeWatch = [&]() {
        const std::string hmaDir = findActiveHmaDir();
        if (hmaDir.empty()) return;
        const std::string scopeDir = hmaDir + "/uid_scope";
        lease.ensure(scopeDir);
        if (scopeDir == watchedScopeDir && wdScope >= 0) return;
        if (wdScope >= 0) {
            inotify_rm_watch(ifd, wdScope);
            wdScope = -1;
        }
        wdScope = inotify_add_watch(ifd, scopeDir.c_str(),
                                    IN_MOVED_TO | IN_CLOSE_WRITE | IN_CREATE | IN_DELETE_SELF);
        if (wdScope >= 0) watchedScopeDir = scopeDir;
    };

    auto attemptSync = [&]() {
        ensureScopeWatch();
        if (!nl.connected() && !nl.connect()) {
            if (!watchedScopeDir.empty()) atomicWriteFile(watchedScopeDir + "/kernel_ack", "ERROR\n");
            if (failStreak < 4) ++failStreak;
            return;
        }
        if (syncOnce(nl, lastGen, isolatedMode, &lease) == 0) {
            failStreak = 0;
        } else {
            nl.disconnect(); /* Force fresh Netlink reconnect on next retry */
            if (failStreak < 4) ++failStreak;
        }
    };

    attemptSync();

    alignas(inotify_event) char evBuf[4096];
    while (!g_stop) {
        pollfd pfd{ifd, POLLIN, 0};
        int timeoutMs = -1;
        if (wdScope < 0 || !nl.connected()) timeoutMs = kRetryScheduleMs[std::min<size_t>(failStreak ? failStreak - 1 : 0, 3)];
        else if (failStreak > 0) timeoutMs = kRetryScheduleMs[std::min<size_t>(failStreak - 1, 3)];

        const int ready = poll(&pfd, 1, timeoutMs);
        if (ready < 0) {
            if (errno == EINTR) {
                if (g_resync) { g_resync = 0; lastGen.clear(); attemptSync(); }
                continue;
            }
            break;
        }
        if (ready == 0) { attemptSync(); continue; }

        bool needSync = false;
        for (;;) {
            const ssize_t len = read(ifd, evBuf, sizeof(evBuf));
            if (len <= 0) break;
            for (ssize_t off = 0; off < len; ) {
                const auto* ev = reinterpret_cast<const inotify_event*>(evBuf + off);
                off += ssize_t(sizeof(inotify_event) + ev->len);
                if (ev->wd == wdMisc) {
                    if (ev->len > 0 && isConfigDirName(ev->name)) {
                        ensureScopeWatch();
                        needSync = true;
                    }
                } else if (ev->wd == wdScope) {
                    if (ev->mask & (IN_DELETE_SELF | IN_IGNORED)) {
                        wdScope = -1;
                        watchedScopeDir.clear();
                        ensureScopeWatch();
                    }
                    if (ev->len == 0 ||
                        strcmp(ev->name, "active") == 0 ||
                        strcmp(ev->name, "kernel_offload") == 0)
                        needSync = true;
                }
            }
        }
        if (needSync || g_resync) {
            if (g_resync) { g_resync = 0; lastGen.clear(); }
            attemptSync();
        }
    }

    if (lease.held()) {
        if (!watchedScopeDir.empty()) atomicWriteFile(watchedScopeDir + "/kernel_ack", "OFF\n");
        if (nl.connected()) nl.clearPolicy();
    }
    lease.release();

    if (wdScope >= 0) inotify_rm_watch(ifd, wdScope);
    if (wdMisc >= 0) inotify_rm_watch(ifd, wdMisc);
    close(ifd);
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    uint8_t isolatedMode = HMA_ISOLATED_UNION;
    if (const char* env = getenv("HMA_ISOLATED_UNION")) {
        if (strcmp(env, "0") == 0) isolatedMode = HMA_ISOLATED_OFF;
        else if (strcmp(env, "1") == 0) isolatedMode = HMA_ISOLATED_UNION;
    }

    std::string mode = "--once";
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--isolated-union") == 0) isolatedMode = HMA_ISOLATED_UNION;
        else if (strcmp(argv[i], "--no-isolated-union") == 0) isolatedMode = HMA_ISOLATED_OFF;
        else mode = argv[i];
    }

    if (mode == "--daemon") return runDaemon(isolatedMode);

    GenlClient nl;
    if (!nl.connect()) {
        fprintf(stderr, "hma_prio_sync: failed to connect to Generic Netlink '%s' (errno=%d)\n",
                HMA_PRIO_GENL_NAME, errno);
        return 2;
    }

    if (mode == "status") return nl.printStatus() ? 0 : 1;
    if (mode == "clear") {
        const std::string hmaDir = findActiveHmaDir();
        if (!hmaDir.empty()) atomicWriteFile(hmaDir + "/uid_scope/kernel_ack", "OFF\n");
        return nl.clearPolicy() ? 0 : 1;
    }
    if (mode == "--once") {
        DaemonLease onceLease;
        std::string lastGen;
        return syncOnce(nl, lastGen, isolatedMode, &onceLease) == 0 ? 0 : 1;
    }

    fprintf(stderr, "Usage: %s [--isolated-union | --no-isolated-union] [--once | --daemon | status | clear]\n", argv[0]);
    return 1;
}
