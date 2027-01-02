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
 *   3. Explicit OFF clears the table. Missing/invalid input is not a user toggle.
 *   4. Validates strict "OFF", summary callers count, duplicate UID rejection,
 *      every HMU4 file (magic, owner, CRC32, popcount), and ALL 4 kretprobes
 *      (HMA_HOOKS_ALL == 0xf) before writing kernel_ack.
 */

#include <algorithm>
#include <sys/file.h>
#include <sys/signalfd.h>
#include <time.h>
#include <string_view>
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
#include <sys/sysmacros.h>
#include <functional>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifdef __ANDROID__
#include <sys/system_properties.h>
#endif

#include "hma_prio_uapi.h"

namespace {

constexpr size_t kHmu4FrameSize = 16 + HMA_BITMAP_BYTES; /* 1266 bytes */
constexpr uint32_t kHmu4Magic   = 0x484d5534u;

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

bool isAllDigits(std::string_view s) {
    if (s.empty() || s.size() > 10) return false;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}

int64_t monotonicMs() {
    timespec t{};
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return 0;
    return int64_t(t.tv_sec) * 1000 + t.tv_nsec / 1000000;
}

uint64_t fnv1a64(std::string_view s) {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : s) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h;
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
    // Allocate a fresh sibling. Never truncate a pre-existing temporary file.
    std::string tmp = path + ".tmp.XXXXXX";
    const int fd = mkostemp(tmp.data(), O_CLOEXEC);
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
    const bool permissions = fchmod(fd, 0644) == 0;
    if (close(fd) != 0 || !permissions) {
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
    bool current(const std::string& scope) const {
        struct stat a{}, b{};
        return fd_ >= 0 && path_ == scope + "/daemon.lock" &&
               fstat(fd_, &a) == 0 && lstat(path_.c_str(), &b) == 0 &&
               S_ISREG(b.st_mode) && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
    }
    void release() {
        if (fd_ >= 0) { close(fd_); fd_ = -1; }
        path_.clear();
    }
    bool ensure(const std::string& scopeDir) {
        const std::string want = scopeDir + "/daemon.lock";
        if (current(scopeDir)) return true;
        release();
        int fd = open(want.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0644);
        if (fd < 0) return false;
        struct stat st{};
        if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 || fchmod(fd, 0644)) {
            close(fd);
            return false;
        }
        struct flock fl{};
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
        if (current(scopeDir)) return true;
        release();
        return false;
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

enum class Switch { Missing, Error, Invalid, Off, On };

Switch readSwitch(const std::string& scope) {
    int fd = open((scope + "/kernel_offload").c_str(), O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW);
    if (fd < 0) return errno == ENOENT ? Switch::Missing : Switch::Error;
    char buf[8]{};
    auto n = readFileAll(fd, buf, sizeof(buf));
    close(fd);
    if (n < 0) return Switch::Error;
    if (!(n == 1 || (n == 2 && buf[1] == '\n'))) return Switch::Invalid;
    if (buf[0] == '1') return Switch::On;
    return buf[0] == '0' ? Switch::Off : Switch::Invalid;
}

enum class Result { Applied, Empty, Off, Cached, Missing, Malformed, Capacity,
                    Io, Session, Lease, Connect, Hooks, Commit, Verify, Ack, Config, Clear };
const char* describe(Result r) {
    switch (r) {
    case Result::Applied: return "已核对本次同步和内核确认";
    case Result::Empty: return "同步完成，当前无有效规则";
    case Result::Off: return "已关闭，内核表已清空";
    case Result::Cached: return "本代未变化";
    case Result::Missing: return "等待 HMA 配置或接管开关";
    case Result::Malformed: return "配置或快照格式错误";
    case Result::Capacity: return "超出容量，等待新快照或手动刷新";
    case Result::Io: return "读取失败或快照尚未就绪";
    case Result::Session: return "会话变化，等待新快照";
    case Result::Lease: return "当前目录未取得独占锁";
    case Result::Connect: return "内核连接失败";
    case Result::Hooks: return "内核接口未完全就绪";
    case Result::Commit: return "提交失败";
    case Result::Verify: return "内核状态核对失败";
    case Result::Ack: return "写入确认失败";
    case Result::Config: return "config.conf 格式或读取错误";
    case Result::Clear: return "未确认内核表已清空";
    }
    return "未知";
}
bool success(Result r) {
    return r == Result::Applied || r == Result::Empty || r == Result::Off || r == Result::Cached;
}
bool waitForInput(Result r) {
    return r == Result::Capacity || r == Result::Malformed || r == Result::Config;
}

Result readSummary(int dir, uint32_t& count) {
    int fd = openat(dir, "summary", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW);
    if (fd < 0) return Result::Io;
    char buf[512];
    const auto n = readFileAll(fd, buf, sizeof(buf));
    close(fd);
    if (n < 0) return Result::Io;
    if (n == 0) return Result::Malformed;
    if (size_t(n) == sizeof(buf) || memchr(buf, 0, n)) return Result::Malformed;
    std::string_view src(buf, size_t(n));
    bool found = false;
    while (!src.empty()) {
        size_t end = src.find('\n');
        auto line = src.substr(0, end);
        src.remove_prefix(end == src.npos ? src.size() : end+1);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (line.substr(0,8) != "callers=") continue;
        if (found || line.size() == 8) return Result::Malformed;
        found = true;
        count = 0;
        for (char c : line.substr(8)) {
            if (c < '0' || c > '9') return Result::Malformed;
            count = count*10 + (c-'0');
            if (count > HMA_MAX_CALLERS) return Result::Capacity;
        }
    }
    return found ? Result::Applied : Result::Malformed;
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

struct DirRefreshReport {
    bool ok = false;
    bool hasDetail = false;
    uint32_t total = 0;
    uint32_t added = 0;
    uint32_t pruned = 0;
    uint32_t errors = 0;
    uint32_t cats[HMA_DIR_CAT_COUNT]{};
    std::string detail;
};

struct QueryReply {
    uint8_t result = HMA_QUERY_UNSCOPED;
    uint32_t resolvedUid = 0;
    uint32_t hiddenCount = 0;
    uint32_t appId = 0xFFFFu;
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
    uint32_t pkgCount = 0;
    uint32_t apkCount = 0;
    uint32_t dirCount = 0;
    uint32_t apkDirCount = 0;
    uint32_t dataDirCount = 0;
    uint64_t hitDir = 0;
    uint64_t hitStat = 0;
    uint64_t tagNamed = 0;
    bool complete = false;
    bool missedAvailable = false;
    uint32_t missed[4]{};
    bool dirCountsAvailable = false;
    bool dirCatsAvailable = false;
    uint32_t dirCats[HMA_DIR_CAT_COUNT]{};
    uint32_t dirAdded = 0;
    uint32_t dirPruned = 0;
    uint32_t dirErrors = 0;
    std::string dirDetail;
    bool degradeAvailable = false;
    uint32_t degradeMask = 0;
    std::string degradeReason;
    std::string generation;
};

[[maybe_unused]] void printAppDirs(const KernelStatus& st, bool hasApk, bool hasData);

class GenlClient {
    int sock_ = -1;
    uint16_t familyId_ = 0;
    uint32_t seq_ = 1;

    struct MsgBuf {
        alignas(4) uint8_t data[64 * 1024];
        size_t len = 0;
    };

    static bool appendAttr(MsgBuf& buf, uint16_t type, const void* payload, size_t plen) {
        if (plen > UINT16_MAX - NLA_HDRLEN || buf.len > sizeof(buf.data) ||
            NLA_ALIGN(NLA_HDRLEN + plen) > sizeof(buf.data) - buf.len ||
            (plen && !payload)) return false;
        auto* nla = reinterpret_cast<nlattr*>(buf.data + buf.len);
        nla->nla_type = type;
        nla->nla_len = uint16_t(NLA_HDRLEN + plen);
        if (plen > 0) memcpy(buf.data + buf.len + NLA_HDRLEN, payload, plen);
        buf.len += NLA_ALIGN(NLA_HDRLEN + plen);
        return true;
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
            if (!appendAttr(req, kv.first, kv.second.data(), kv.second.size())) {
                errno = EMSGSIZE;
                return false;
            }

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
            // Pad attributes may repeat. Effective attributes are singletons.
            if (t != HMA_PRIO_ATTR_UNSPEC && t <= HMA_PRIO_ATTR_MAX) {
                if (out[t]) return false;
                out[t] = nla;
            }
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

    // Joint atomic transaction: swaps UID policy and package->app_id table together.
    bool pushPolicyAndPackages(const std::string& gen,
                               const std::vector<CallerRow>& rows,
                               uint8_t isolatedMode,
                               const std::vector<std::pair<std::string, uint32_t>>& pkgs,
                               uint32_t dataDirCount = 0,
                               const std::vector<std::vector<uint8_t>>* dataDirStats = nullptr) {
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

        const uint32_t pkgCount = uint32_t(std::min<size_t>(pkgs.size(), HMA_MAX_PACKAGES));
        std::vector<std::pair<uint16_t, std::vector<uint8_t>>> pkgBegAttrs = {
            {HMA_PRIO_ATTR_TX_ID, packPod(txId)},
            {HMA_PRIO_ATTR_EXPECTED_ROWS, packPod(pkgCount)},
            {HMA_PRIO_ATTR_DATA_DIR_COUNT, packPod(dataDirCount)},
        };
        if (dataDirStats && !dataDirStats->empty() && !(*dataDirStats)[0].empty())
            pkgBegAttrs.emplace_back(HMA_PRIO_ATTR_DATA_DIR_STATS, (*dataDirStats)[0]);
        if (!transact(familyId_, HMA_PRIO_CMD_PKG_BEGIN, HMA_PRIO_GENL_VERSION, pkgBegAttrs))
            return false;
        std::vector<uint8_t> pblob;
        pblob.reserve(HMA_MAX_PKG_BLOB_BYTES);
        auto flushPkg = [&]() -> bool {
            if (pblob.empty()) return true;
            const bool ok = transact(familyId_, HMA_PRIO_CMD_PKG_ADD, HMA_PRIO_GENL_VERSION,
                                     {{HMA_PRIO_ATTR_TX_ID, packPod(txId)},
                                      {HMA_PRIO_ATTR_PKG_BLOB, pblob}});
            pblob.clear();
            return ok;
        };
        for (uint32_t i = 0; i < pkgCount; ++i) {
            const auto& name = pkgs[i].first;
            if (name.empty() || name.size() >= HMA_PKG_NAME_MAX) continue;
            const size_t need = 6 + name.size();
            if (pblob.size() + need > HMA_MAX_PKG_BLOB_BYTES && !flushPkg()) return false;
            const uint32_t appId = pkgs[i].second;
            const uint16_t nlen = uint16_t(name.size());
            const size_t pos = pblob.size();
            pblob.resize(pos + need);
            memcpy(pblob.data() + pos, &appId, 4);
            memcpy(pblob.data() + pos + 4, &nlen, 2);
            memcpy(pblob.data() + pos + 6, name.data(), nlen);
        }
        if (!flushPkg()) return false;
        if (dataDirStats) {
            for (size_t i = 1; i < dataDirStats->size(); ++i) {
                if ((*dataDirStats)[i].empty()) continue;
                if (!transact(familyId_, HMA_PRIO_CMD_PKG_ADD, HMA_PRIO_GENL_VERSION,
                              {{HMA_PRIO_ATTR_TX_ID, packPod(txId)},
                               {HMA_PRIO_ATTR_DATA_DIR_STATS, (*dataDirStats)[i]}}))
                    return false;
            }
        }
        return transact(familyId_, HMA_PRIO_CMD_COMMIT, HMA_PRIO_GENL_VERSION,
                        {{HMA_PRIO_ATTR_TX_ID, packPod(txId)}});
    }

    bool clearPolicy() {
        return transact(familyId_, HMA_PRIO_CMD_CLEAR, HMA_PRIO_GENL_VERSION, {});
    }

    bool pushPackages(const std::vector<std::pair<std::string, uint32_t>>& pkgs,
                      uint32_t dataDirCount = 0,
                      const std::vector<std::vector<uint8_t>>* dataDirStats = nullptr) {
        const uint32_t count = uint32_t(std::min<size_t>(pkgs.size(), HMA_MAX_PACKAGES));
        std::vector<std::pair<uint16_t, std::vector<uint8_t>>> attrs = {
            {HMA_PRIO_ATTR_EXPECTED_ROWS, packPod(count)},
            {HMA_PRIO_ATTR_DATA_DIR_COUNT, packPod(dataDirCount)},
        };
        if (dataDirStats && !dataDirStats->empty() && !(*dataDirStats)[0].empty())
            attrs.emplace_back(HMA_PRIO_ATTR_DATA_DIR_STATS, (*dataDirStats)[0]);
        if (!transact(familyId_, HMA_PRIO_CMD_PKG_BEGIN, HMA_PRIO_GENL_VERSION, attrs))
            return false;
        std::vector<uint8_t> blob;
        blob.reserve(HMA_MAX_PKG_BLOB_BYTES);
        auto flushBlob = [&]() -> bool {
            if (blob.empty()) return true;
            const bool ok = transact(familyId_, HMA_PRIO_CMD_PKG_ADD, HMA_PRIO_GENL_VERSION,
                                     {{HMA_PRIO_ATTR_PKG_BLOB, blob}});
            blob.clear();
            return ok;
        };
        for (uint32_t i = 0; i < count; ++i) {
            const auto& name = pkgs[i].first;
            if (name.empty() || name.size() >= HMA_PKG_NAME_MAX) continue;
            const size_t need = 6 + name.size();
            if (blob.size() + need > HMA_MAX_PKG_BLOB_BYTES && !flushBlob()) return false;
            const uint32_t appId = pkgs[i].second;
            const uint16_t nlen = uint16_t(name.size());
            const size_t pos = blob.size();
            blob.resize(pos + need);
            memcpy(blob.data() + pos, &appId, 4);
            memcpy(blob.data() + pos + 4, &nlen, 2);
            memcpy(blob.data() + pos + 6, name.data(), nlen);
        }
        if (!flushBlob()) return false;
        if (dataDirStats) {
            for (size_t i = 1; i < dataDirStats->size(); ++i) {
                if ((*dataDirStats)[i].empty()) continue;
                if (!transact(familyId_, HMA_PRIO_CMD_PKG_ADD, HMA_PRIO_GENL_VERSION,
                              {{HMA_PRIO_ATTR_DATA_DIR_STATS, (*dataDirStats)[i]}}))
                    return false;
            }
        }
        return transact(familyId_, HMA_PRIO_CMD_PKG_COMMIT, HMA_PRIO_GENL_VERSION, {});
    }

    bool pushApks(const std::vector<hma_apk_wire>& apks,
                  uint32_t apkDirCount = 0,
                  const std::vector<uint8_t>* apkDirStats = nullptr) {
        const uint32_t count = uint32_t(std::min<size_t>(apks.size(), HMA_MAX_APKS));
        std::vector<std::pair<uint16_t, std::vector<uint8_t>>> attrs = {
            {HMA_PRIO_ATTR_EXPECTED_ROWS, packPod(count)},
            {HMA_PRIO_ATTR_APK_DIR_COUNT, packPod(apkDirCount)},
        };
        if (apkDirStats && !apkDirStats->empty())
            attrs.emplace_back(HMA_PRIO_ATTR_APK_DIR_STATS, *apkDirStats);
        if (!transact(familyId_, HMA_PRIO_CMD_APK_BEGIN, HMA_PRIO_GENL_VERSION, attrs))
            return false;
        std::vector<uint8_t> blob;
        size_t idx = 0;
        while (idx < count) {
            const size_t batch = std::min<size_t>(HMA_MAX_APKS_PER_MSG, count - idx);
            blob.resize(batch * sizeof(hma_apk_wire));
            memcpy(blob.data(), apks.data() + idx, blob.size());
            if (!transact(familyId_, HMA_PRIO_CMD_APK_ADD, HMA_PRIO_GENL_VERSION,
                          {{HMA_PRIO_ATTR_APK_BLOB, blob}}))
                return false;
            idx += batch;
        }
        return transact(familyId_, HMA_PRIO_CMD_APK_COMMIT, HMA_PRIO_GENL_VERSION, {});
    }

    bool patchApks(const std::vector<hma_apk_wire>& adds,
                   const std::vector<hma_apk_del_wire>& dels,
                   uint32_t apkDirCount = 0,
                   const std::vector<uint8_t>* apkDirStats = nullptr,
                   bool forceMeta = false) {
        if (adds.empty() && dels.empty() && !forceMeta) return true;
        if (adds.size() > HMA_MAX_APKS_PER_MSG || dels.size() > HMA_MAX_APKS_PER_MSG)
            return false;
        std::vector<std::pair<uint16_t, std::vector<uint8_t>>> attrs;
        if (!adds.empty()) {
            std::vector<uint8_t> b(adds.size() * sizeof(hma_apk_wire));
            memcpy(b.data(), adds.data(), b.size());
            attrs.emplace_back(HMA_PRIO_ATTR_APK_BLOB, std::move(b));
        }
        if (!dels.empty()) {
            std::vector<uint8_t> b(dels.size() * sizeof(hma_apk_del_wire));
            memcpy(b.data(), dels.data(), b.size());
            attrs.emplace_back(HMA_PRIO_ATTR_APK_DEL_BLOB, std::move(b));
        }
        attrs.emplace_back(HMA_PRIO_ATTR_APK_DIR_COUNT, packPod(apkDirCount));
        if (apkDirStats)
            attrs.emplace_back(HMA_PRIO_ATTR_APK_DIR_STATS, *apkDirStats);
        return transact(familyId_, HMA_PRIO_CMD_APK_PATCH, HMA_PRIO_GENL_VERSION, attrs);
    }

    using Attrs = std::array<const nlattr*, HMA_PRIO_ATTR_MAX + 1>;

    static bool readReportText(const nlattr* attr, size_t limit, std::string& text) {
        text.clear();
        if (!attr || attr->nla_len <= NLA_HDRLEN || attr->nla_len > NLA_HDRLEN + limit)
            return false;
        const auto* data=reinterpret_cast<const char*>(attr)+NLA_HDRLEN;
        const size_t n=attr->nla_len-NLA_HDRLEN;
        if (data[n-1]) return false;
        for (size_t i=0; i+1<n; ++i)
            if (static_cast<unsigned char>(data[i])<32 || data[i]==127) return false;
        text.assign(data,n-1);
        return true;
    }

    static bool readWord(const Attrs& a, size_t id, uint32_t& v) {
        if (!a[id] || a[id]->nla_len!=NLA_HDRLEN+sizeof(v)) return false;
        memcpy(&v,reinterpret_cast<const uint8_t*>(a[id])+NLA_HDRLEN,sizeof(v));
        return true;
    }

    static bool readCategories(const Attrs& a, uint32_t total, uint32_t (&cats)[HMA_DIR_CAT_COUNT]) {
        const auto* attr=a[HMA_PRIO_ATTR_DIR_CATS];
        if (!attr || attr->nla_len!=NLA_HDRLEN+sizeof(cats)) return false;
        memcpy(cats,reinterpret_cast<const uint8_t*>(attr)+NLA_HDRLEN,sizeof(cats));
        uint64_t sum=0;
        for (auto count:cats) sum+=count;
        return sum==total;
    }

    bool refreshDirs(DirRefreshReport* repOut = nullptr,
                     const std::vector<uint32_t>* userIds = nullptr) {
        std::vector<std::pair<uint16_t, std::vector<uint8_t>>> attrs;
        if (userIds && !userIds->empty()) {
            const size_t n = std::min<size_t>(userIds->size(), HMA_MAX_DIR_USERS);
            std::vector<uint8_t> b(n * sizeof(uint32_t));
            memcpy(b.data(), userIds->data(), b.size());
            attrs.emplace_back(HMA_PRIO_ATTR_USER_IDS, std::move(b));
        }
        MsgBuf reply{};
        if (!transact(familyId_, HMA_PRIO_CMD_DIR_REFRESH, HMA_PRIO_GENL_VERSION, attrs, &reply))
            return false;
        if (!repOut) return true;
        *repOut = {};
        Attrs a{};
        if (!parseAttrs(reply,a)) return true;
        auto& r=*repOut;
        r.hasDetail=readReportText(a[HMA_PRIO_ATTR_DIR_DETAIL],HMA_DIR_DETAIL_MAX,r.detail);
        r.ok=readWord(a,HMA_PRIO_ATTR_DIR_COUNT,r.total) &&
             readWord(a,HMA_PRIO_ATTR_DIR_ADDED,r.added) &&
             readWord(a,HMA_PRIO_ATTR_DIR_PRUNED,r.pruned) &&
             readWord(a,HMA_PRIO_ATTR_DIR_ERRORS,r.errors) &&
             readCategories(a,r.total,r.cats) && r.hasDetail;
        // Return transport success even on malformed diagnostics. Do not repeat writes.
        return true;
    }

    bool queryRule(uint32_t callerUid, bool hasTargetUid, uint32_t targetUid,
                   const std::string& pkgName, QueryReply& out) {
        std::vector<std::pair<uint16_t, std::vector<uint8_t>>> attrs;
        attrs.emplace_back(HMA_PRIO_ATTR_QUERY_CALLER, packPod(callerUid));
        if (!pkgName.empty()) {
            attrs.emplace_back(HMA_PRIO_ATTR_QUERY_PKG, packStr(pkgName));
        } else if (hasTargetUid) {
            attrs.emplace_back(HMA_PRIO_ATTR_QUERY_TARGET, packPod(targetUid));
        }
        MsgBuf reply{};
        if (!transact(familyId_, HMA_PRIO_CMD_QUERY, HMA_PRIO_GENL_VERSION, attrs, &reply))
            return false;
        std::array<const nlattr*, HMA_PRIO_ATTR_MAX + 1> a{};
        if (!parseAttrs(reply, a)) return false;
        const auto* result=a[HMA_PRIO_ATTR_QUERY_RESULT];
        if (!result || result->nla_len!=NLA_HDRLEN+1) return false;
        QueryReply parsed{};
        memcpy(&parsed.result,reinterpret_cast<const uint8_t*>(result)+NLA_HDRLEN,1);
        if (parsed.result>HMA_QUERY_PKG_NOT_FOUND ||
            !readWord(a,HMA_PRIO_ATTR_QUERY_RESOLVED,parsed.resolvedUid) ||
            !readWord(a,HMA_PRIO_ATTR_QUERY_HIDDEN_COUNT,parsed.hiddenCount) ||
            !readWord(a,HMA_PRIO_ATTR_QUERY_APP_ID,parsed.appId) ||
            parsed.resolvedUid>0x7fffffffU || parsed.hiddenCount>HMA_APP_ID_COUNT ||
            (parsed.appId!=0xffffu && parsed.appId>=HMA_APP_ID_COUNT)) return false;
        out=parsed;
        return true;
    }

    // Presentation only. The sync path does not request or consume these flags.
    using StatusFields = std::array<bool, HMA_PRIO_ATTR_MAX + 1>;
    bool queryStatus(KernelStatus& out, StatusFields* display = nullptr) {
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
        auto exact = [&](int id, size_t n) {
            return a[id] && a[id]->nla_len == NLA_HDRLEN+n;
        };
        out.complete = exact(HMA_PRIO_ATTR_ENABLED,1) && exact(HMA_PRIO_ATTR_CALLER_COUNT,4) &&
            exact(HMA_PRIO_ATTR_HOOKS_MASK,4) && exact(HMA_PRIO_ATTR_HIDDEN_PAIRS,8) &&
            exact(HMA_PRIO_ATTR_ISOLATED_MODE,1) && a[HMA_PRIO_ATTR_GEN_STR] &&
            getU8(HMA_PRIO_ATTR_ENABLED)<=1 && getU8(HMA_PRIO_ATTR_ISOLATED_MODE)<=1;
        out.enabled = getU8(HMA_PRIO_ATTR_ENABLED) != 0;
        out.isolatedMode = getU8(HMA_PRIO_ATTR_ISOLATED_MODE);
        out.hooksMask = getU32(HMA_PRIO_ATTR_HOOKS_MASK);
        out.callerCount = getU32(HMA_PRIO_ATTR_CALLER_COUNT);
        out.maxCallers = getU32(HMA_PRIO_ATTR_MAX_CALLERS);
        out.hiddenPairs = getU64(HMA_PRIO_ATTR_HIDDEN_PAIRS);
        out.hitGet = getU64(HMA_PRIO_ATTR_HIT_GETPRIO);
        out.hitSet = getU64(HMA_PRIO_ATTR_HIT_SETPRIO);
        out.hitIo = getU64(HMA_PRIO_ATTR_HIT_IOPRIO);
        out.pkgCount = getU32(HMA_PRIO_ATTR_PKG_COUNT);
        out.apkCount = getU32(HMA_PRIO_ATTR_APK_COUNT);
        out.dirCount = getU32(HMA_PRIO_ATTR_DIR_COUNT);
        out.apkDirCount = getU32(HMA_PRIO_ATTR_APK_DIR_COUNT);
        out.dataDirCount = getU32(HMA_PRIO_ATTR_DATA_DIR_COUNT);
        out.hitDir = getU64(HMA_PRIO_ATTR_HIT_DIR);
        out.hitStat = getU64(HMA_PRIO_ATTR_HIT_STAT);
        out.tagNamed = getU64(HMA_PRIO_ATTR_TAG_NAMED);
        const auto* misses = a[HMA_PRIO_ATTR_MISSED];
        out.missedAvailable = misses && misses->nla_len == NLA_HDRLEN + sizeof(out.missed);
        if (out.missedAvailable)
            memcpy(out.missed, reinterpret_cast<const uint8_t*>(misses) + NLA_HDRLEN, sizeof(out.missed));
        out.generation.clear();
        out.dirCatsAvailable=exact(HMA_PRIO_ATTR_DIR_COUNT,4) &&
            readCategories(a,out.dirCount,out.dirCats);
        out.dirCountsAvailable=readWord(a,HMA_PRIO_ATTR_DIR_ADDED,out.dirAdded) &&
            readWord(a,HMA_PRIO_ATTR_DIR_PRUNED,out.dirPruned) &&
            readWord(a,HMA_PRIO_ATTR_DIR_ERRORS,out.dirErrors);
        readReportText(a[HMA_PRIO_ATTR_DIR_DETAIL],HMA_DIR_DETAIL_MAX,out.dirDetail);
        out.degradeAvailable=readWord(a,HMA_PRIO_ATTR_DEGRADE_MASK,out.degradeMask);
        readReportText(a[HMA_PRIO_ATTR_DEGRADE_REASON],HMA_DEGRADE_REASON_MAX,out.degradeReason);
        if (const auto* attr = a[HMA_PRIO_ATTR_GEN_STR]) {
            const auto* gen = reinterpret_cast<const char*>(attr) + NLA_HDRLEN;
            const size_t len = attr->nla_len - NLA_HDRLEN;
            if (!len || gen[len - 1] != 0 || memchr(gen, 0, len - 1)) return false;
            out.generation.assign(gen, len - 1);
        }
        if (display) {
            auto& ok = *display;
            ok.fill(false);
            ok[HMA_PRIO_ATTR_ENABLED] = exact(HMA_PRIO_ATTR_ENABLED, 1) && getU8(HMA_PRIO_ATTR_ENABLED) <= 1;
            ok[HMA_PRIO_ATTR_ISOLATED_MODE] = exact(HMA_PRIO_ATTR_ISOLATED_MODE, 1) && out.isolatedMode <= 1;
            ok[HMA_PRIO_ATTR_GEN_STR] = a[HMA_PRIO_ATTR_GEN_STR] &&
                std::none_of(out.generation.begin(), out.generation.end(),
                             [](unsigned char ch) { return ch < 32 || ch == 127; });
            for (int id : {HMA_PRIO_ATTR_HOOKS_MASK, HMA_PRIO_ATTR_CALLER_COUNT, HMA_PRIO_ATTR_MAX_CALLERS,
                           HMA_PRIO_ATTR_PKG_COUNT, HMA_PRIO_ATTR_APK_COUNT, HMA_PRIO_ATTR_DIR_COUNT,
                           HMA_PRIO_ATTR_APK_DIR_COUNT, HMA_PRIO_ATTR_DATA_DIR_COUNT})
                ok[id] = exact(id, sizeof(uint32_t));
            for (int id : {HMA_PRIO_ATTR_HIDDEN_PAIRS, HMA_PRIO_ATTR_TAG_NAMED, HMA_PRIO_ATTR_HIT_GETPRIO,
                           HMA_PRIO_ATTR_HIT_SETPRIO, HMA_PRIO_ATTR_HIT_IOPRIO, HMA_PRIO_ATTR_HIT_DIR, HMA_PRIO_ATTR_HIT_STAT})
                ok[id] = exact(id, sizeof(uint64_t));
        }
        return true;
    }

    bool printStatus() {
        KernelStatus st{};
        StatusFields ok{};
        if (!queryStatus(st, &ok)) return false;
        const auto number = [&](int id, uint64_t value) {
            return ok[id] ? std::to_string(value) : std::string("unavailable");
        };
        if (!st.complete) printf("STATUS incomplete (diagnostic only)\n");
        printf("sync=1.0.19  protocol=%u (client)\n", unsigned(HMA_PRIO_GENL_VERSION));
        printf("hma_prio_shield status:\n");
        printf("  enabled      : %s\n", !ok[HMA_PRIO_ATTR_ENABLED] ? "unavailable" : (st.enabled ? "yes" : "no"));
        printf("  isolated_mode: %s\n", !ok[HMA_PRIO_ATTR_ISOLATED_MODE] ? "unavailable" :
               (st.isolatedMode == HMA_ISOLATED_UNION ? "union" : "off"));
        printf("  generation   : %s\n", !ok[HMA_PRIO_ATTR_GEN_STR] ? "unavailable" :
               (st.generation.empty() ? "(none)" : st.generation.c_str()));
        if (!ok[HMA_PRIO_ATTR_HOOKS_MASK]) puts("  hooks        : unavailable");
        else printf("  hooks        : 0x%x (getprio=%d setprio=%d ioprio_get=%d ioprio_set=%d tag=%d apk=%d lookup=%d dir=%d)\n",
               st.hooksMask,
               (st.hooksMask & HMA_HOOK_GETPRIO) ? 1 : 0,
               (st.hooksMask & HMA_HOOK_SETPRIO) ? 1 : 0,
               (st.hooksMask & HMA_HOOK_IOPRIO_GET) ? 1 : 0,
               (st.hooksMask & HMA_HOOK_IOPRIO_SET) ? 1 : 0,
               (st.hooksMask & HMA_HOOK_COMMIT_CREDS) ? 1 : 0,
               (st.hooksMask & HMA_HOOK_VFS_OPEN) ? 1 : 0,
               (st.hooksMask & HMA_HOOK_LOOKUP) ? 1 : 0,
               (st.hooksMask & HMA_HOOK_DIR_GUARD) ? 1 : 0);
        if (st.missedAvailable)
            printf("  nmissed      : getprio=%u setprio=%u ioprio_get=%u ioprio_set=%u\n",
                   st.missed[0], st.missed[1], st.missed[2], st.missed[3]);
        else
            printf("  nmissed      : unavailable\n");
        printf("  callers      : %s / %s\n", number(HMA_PRIO_ATTR_CALLER_COUNT, st.callerCount).c_str(),
               number(HMA_PRIO_ATTR_MAX_CALLERS, st.maxCallers).c_str());
        printf("  hidden_pairs : %s\n", number(HMA_PRIO_ATTR_HIDDEN_PAIRS, st.hiddenPairs).c_str());
        printf("  tracked      : pkgs=%s apks=%s dir_guards=%s tag_named=%s\n",
               number(HMA_PRIO_ATTR_PKG_COUNT, st.pkgCount).c_str(),
               number(HMA_PRIO_ATTR_APK_COUNT, st.apkCount).c_str(),
               number(HMA_PRIO_ATTR_DIR_COUNT, st.dirCount).c_str(),
               number(HMA_PRIO_ATTR_TAG_NAMED, st.tagNamed).c_str());
        if (st.dirCatsAvailable)
            printf("  dir_cats     : stat=%u data=%u ext=%u cgroup=%u (活动父目录)\n",
                   st.dirCats[HMA_DIR_CAT_STAT], st.dirCats[HMA_DIR_CAT_DATA],
                   st.dirCats[HMA_DIR_CAT_EXT], st.dirCats[HMA_DIR_CAT_CGROUP]);
        else puts("  dir_cats     : unavailable");
        printAppDirs(st, ok[HMA_PRIO_ATTR_APK_DIR_COUNT], ok[HMA_PRIO_ATTR_DATA_DIR_COUNT]);
        if (st.dirCountsAvailable) {
            printf("  dir_refresh  : added=%u pruned=%u errors=%u\n",st.dirAdded,st.dirPruned,st.dirErrors);
            if (st.dirErrors)
                printf("  dir_error    : %s\n",st.dirDetail.empty() ? "unavailable" : st.dirDetail.c_str());
        } else puts("  dir_refresh  : unavailable");
        if (st.degradeAvailable) {
            const bool inconsistent=(st.degradeMask==0)!=(st.degradeReason=="none");
            printf("  degraded     : 0x%x (%s)\n",st.degradeMask,
                   (inconsistent || st.degradeReason.empty()) ? "unknown" : st.degradeReason.c_str());
        } else puts("  degraded     : unavailable");
        printf("  hits         : getprio=%s setprio=%s ioprio=%s dir=%s stat=%s\n",
               number(HMA_PRIO_ATTR_HIT_GETPRIO, st.hitGet).c_str(),
               number(HMA_PRIO_ATTR_HIT_SETPRIO, st.hitSet).c_str(),
               number(HMA_PRIO_ATTR_HIT_IOPRIO, st.hitIo).c_str(),
               number(HMA_PRIO_ATTR_HIT_DIR, st.hitDir).c_str(),
               number(HMA_PRIO_ATTR_HIT_STAT, st.hitStat).c_str());
        return st.complete;
    }
};

struct SnapshotInfo {
    std::string bootId;
    std::string serverStart;
    std::string generation;
    std::vector<CallerRow> rows;
    std::string key;
    std::string active;
    Switch flag = Switch::Missing;
};

bool readControl(const std::string& path, std::string& text, size_t limit=191) {
    int fd = open(path.c_str(), O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd < 0) return false;
    text.resize(limit+1);
    const auto n = readFileAll(fd, text.data(), text.size());
    const int savedErrno = errno;
    close(fd);
    if (n < 0) { errno = savedErrno; return false; }
    if (size_t(n) > limit || memchr(text.data(), 0, n)) { errno = EBADMSG; return false; }
    text.resize(size_t(n));
    return true;
}

Result loadSnapshot(const std::string& scopeDir, const std::string& lastKey,
                    uint8_t mode, SnapshotInfo& out) {
    out = {};
    out.flag = readSwitch(scopeDir);
    if (out.flag == Switch::Off) return Result::Off;
    // An explicit active=OFF also takes precedence when the flag file is damaged.
    if (out.flag != Switch::On && readControl(scopeDir+"/active",out.active) &&
        isExactOff(out.active.data(),out.active.size())) return Result::Off;
    if (out.flag == Switch::Error) return Result::Io;
    if (out.flag == Switch::Missing) return Result::Missing;
    if (out.flag == Switch::Invalid) return Result::Malformed;
    errno = 0;
    if (!readControl(scopeDir + "/active", out.active))
        return errno == EBADMSG ? Result::Malformed : Result::Io;
    if (isExactOff(out.active.data(),out.active.size())) return Result::Off;
    const auto start = out.active.find_first_not_of(" \t\r\n\v\f");
    if (start == std::string::npos) return Result::Malformed;
    auto token = [&](size_t& i) {
        auto k = out.active.find_first_of(" \t\r\n\v\f",i);
        auto v = out.active.substr(i, k == std::string::npos ? k : k-i);
        i = out.active.find_first_not_of(" \t\r\n\v\f", k);
        return v;
    };
    size_t pos = start;
    auto policyBoot = token(pos);
    if (pos == std::string::npos) return Result::Malformed;
    auto policySrv = token(pos);
    if (pos == std::string::npos) return Result::Malformed;
    auto gen = token(pos);
    if (pos != std::string::npos || policyBoot.size() > 47 || policySrv.size() > 31 ||
        gen.size() < 2 || gen.size() > 63 || gen[0] != 'g' ||
        gen.find_first_not_of("0123456789_",1) != std::string::npos) return Result::Malformed;

    std::string curBoot;
    if (!readBootId(curBoot)) return Result::Io;
    if (curBoot != policyBoot) return Result::Session;
#ifdef __ANDROID__
    char srvProp[PROP_VALUE_MAX]{};
    if (__system_property_get("sys.system_server.start_count", srvProp) > 0 &&
        policySrv != srvProp) return Result::Session;
#endif
    out.bootId = policyBoot;
    out.serverStart = policySrv;
    out.generation = gen;
    out.key = scopeDir + " " + policyBoot + " " + policySrv + " " + gen + " " + std::to_string(mode);
    if (lastKey == out.key) return Result::Cached;
    const int dfd = open((scopeDir + "/" + gen).c_str(), O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (dfd < 0) return Result::Io;
    DIR* dir = fdopendir(dfd);
    if (!dir) { close(dfd); return Result::Io; }
    uint32_t expectedCallers = 0;
    auto rc = readSummary(dirfd(dir), expectedCallers);
    if (rc != Result::Applied) { closedir(dir); return rc; }
    out.rows.reserve(expectedCallers);
    std::unordered_set<uint32_t> extraUsers;
    // Each canonical decimal UID has a single filename in this snapshot.
    // Track duplicates separately in case readdir races a directory mutation.
    std::unordered_set<uint32_t> seenUids;
    seenUids.reserve(expectedCallers);

    auto failure = Result::Malformed;
    bool ok = true;
    for (;;) {
        errno = 0;
        auto* ent = readdir(dir);
        if (!ent) { if (errno) { ok = false; failure = Result::Io; } break; }
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0 ||
            strcmp(ent->d_name, "summary") == 0)
            continue;
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        char* end = nullptr;
        const unsigned long uidVal = strtoul(ent->d_name, &end, 10);
        if (!end || *end != '\0') continue;
        if (ent->d_name[0] == '0' || errno == ERANGE || uidVal > 0x7fffffffUL || !isAppUid(uint32_t(uidVal))) { ok = false; break; }
        if (uidVal >= HMA_USER_RANGE) extraUsers.insert(uint32_t(uidVal)/HMA_USER_RANGE);
        if (extraUsers.size() > HMA_MAX_EXTRA_USERS || out.rows.size() >= HMA_MAX_CALLERS) {
            ok = false; failure = Result::Capacity; break;
        }
        if (out.rows.size() >= expectedCallers) { ok = false; break; }
        if (!seenUids.insert(uint32_t(uidVal)).second) {
            fprintf(stderr, "hma_prio_sync: duplicate UID %lu in gen=%s; aborting\n", uidVal, gen.c_str());
            ok = false;
            break;
        }

        const int fd = openat(dirfd(dir), ent->d_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0) { ok = false; failure = Result::Io; break; }
        uint8_t frame[kHmu4FrameSize + 1]{};
        const ssize_t rn = readFileAll(fd, frame, sizeof(frame));
        close(fd);
        if (rn != ssize_t(kHmu4FrameSize)) { ok = false; if (rn < 0) failure = Result::Io; break; }

        const uint32_t magic = readBe32(frame);
        const uint32_t owner = readBe32(frame + 4);
        const uint32_t count = readBe32(frame + 8);
        const uint32_t storedCrc = readBe32(frame + kHmu4FrameSize - 4);
        const auto self = uint32_t(uidVal) % HMA_USER_RANGE - HMA_FIRST_APP_ID;
        if (magic != kHmu4Magic || owner != uint32_t(uidVal) ||
            (frame[12 + self / 8] & (1u << (self % 8))) != 0 ||
            storedCrc != crc32(frame, kHmu4FrameSize - 4) ||
            count == 0 || count >= HMA_APP_ID_COUNT ||
            popcountBitmap(frame + 12) != count) {
            fprintf(stderr, "hma_prio_sync: corrupt HMU4 file %s in gen=%s; keeping previous policy\n",
                    ent->d_name, gen.c_str());
            ok = false;
            break;
        }
        CallerRow row{};
        row.callerUid = owner;
        memcpy(row.bits.data(), frame + 12, HMA_BITMAP_BYTES);
        out.rows.push_back(row);
    }
    closedir(dir);

    if (!ok || out.rows.size() != expectedCallers) {
        out.rows.clear();
        return failure;
    }
    return Result::Applied;
}


uint32_t encodeKernelDev(dev_t d) {
    const uint32_t maj = uint32_t(major(d)) & 0xfffu;
    const uint32_t min = uint32_t(minor(d)) & 0xfffffu;
    return (min & 0xffu) | (maj << 8) | ((min & ~0xffu) << 12);
}

struct DirStatKey {
    uint64_t dev = 0;
    uint64_t ino = 0;
    int64_t mtimeSec = 0;
    int64_t mtimeNsec = 0;
    bool operator==(const DirStatKey& o) const {
        return dev == o.dev && ino == o.ino &&
               mtimeSec == o.mtimeSec && mtimeNsec == o.mtimeNsec;
    }
};

struct PkgDirCacheEntry {
    uint32_t appId = 0;
    DirStatKey dirKey{};
    bool hasLibDir = false;
    DirStatKey libKey{};
    std::vector<hma_apk_wire> apks;
    std::vector<hma_apk_wire> sos;
    size_t soSeen = 0;
    uint64_t seenGen = 0;
};

// These aggregates are for status only. Nothing in the policy or ACK path reads the file.
const std::string runtime = "/dev/.hma_prio_ctl";
const std::string appDirsFile = runtime + "/app-dirs.v1";

struct DataDirReport {
    enum class State { Unknown, Partial, Complete };
    State state = State::Unknown;
    uint32_t count = 0;
    std::vector<std::vector<uint8_t>> dirStatChunks;
    std::string label() const {
        if (state == State::Complete) return std::to_string(count);
        if (state == State::Partial) return "partial(" + std::to_string(count) + ")";
        return "unavailable";
    }
};

bool privateStatsDir() {
    struct stat st{};
    return lstat(runtime.c_str(), &st) == 0 && S_ISDIR(st.st_mode) &&
           st.st_uid == geteuid() && !(st.st_mode & 0077);
}

void saveAppDirs(const std::string& apk, const std::string& data) {
    if (!privateStatsDir()) return;
    const std::string line = apk + " " + data + "\n";
    std::string old;
    if (readControl(appDirsFile, old, 64) && old == line) return;
    if (!atomicWriteFile(appDirsFile, line)) {
        perror("app-dirs.v1");
        unlink(appDirsFile.c_str());
    }
}

bool validDirLabel(std::string_view value, bool allowPartial) {
    if (value == "unavailable") return true;
    if (allowPartial && value.size() >= 10 && value.substr(0, 8) == "partial(" && value.back() == ')') {
        value.remove_prefix(8);
        value.remove_suffix(1);
    }
    return isAllDigits(value) && (value.size() == 1 || value.front() != '0') &&
           (value.size() < 10 || value <= "4294967295");
}

[[maybe_unused]] void printAppDirs(const KernelStatus& st, bool hasApk, bool hasData) {
    std::string line, apk = "unavailable", data = "unavailable";
    const char* source = "no_sample";
    if (st.complete && st.enabled && privateStatsDir() && readControl(appDirsFile, line, 64) &&
        !line.empty() && line.back() == '\n') {
        line.pop_back();
        const auto sep = line.find(' ');
        if (sep != line.npos && validDirLabel(line.substr(0, sep), false) &&
            validDirLabel(line.substr(sep + 1), true)) {
            apk = line.substr(0, sep);
            data = line.substr(sep + 1);
            source = "last_scan";
        }
    }
    printf("  app_dirs     : apk_dirs=%s data_dirs=%s\n", apk.c_str(), data.c_str());
    // A legacy kernel reply has no indication of scan completeness. Keep its
    // counters separate, even when both happen to be zero.
    printf("  dirs_source  : %s (raw_apk=%s raw_data=%s)\n", source,
           hasApk ? std::to_string(st.apkDirCount).c_str() : "unavailable",
           hasData ? std::to_string(st.dataDirCount).c_str() : "unavailable");
}

struct AuxSyncCache {
    std::unordered_map<std::string, PkgDirCacheEntry> dirCache;
    uint64_t scanGen = 0;
    DataDirReport jointData{}; // consumed only after a joint commit in this iteration
};

struct ApkKey {
    uint32_t dev;
    uint64_t ino;
    bool operator==(const ApkKey& o) const { return dev == o.dev && ino == o.ino; }
};
struct ApkKeyHash {
    size_t operator()(const ApkKey& k) const {
        uint64_t x = k.ino ^ (uint64_t(k.dev) * 0x9e3779b97f4a7c15ULL);
        x ^= x >> 33;
        return size_t(x);
    }
};

struct AuxApkState {
    bool baseSynced = false;
    std::unordered_map<ApkKey, uint32_t, ApkKeyHash> active;
    uint32_t lastApkDirCount = 0;
    std::vector<uint8_t> lastApkDirStats;
    void reset() {
        baseSynced = false;
        active.clear();
        lastApkDirCount = 0;
        lastApkDirStats.clear();
    }
};

static AuxSyncCache& globalAuxCache() {
    static AuxSyncCache c;
    return c;
}

static AuxApkState& globalApkState() {
    static AuxApkState s;
    return s;
}

bool collectPackagesList(std::vector<std::pair<std::string, uint32_t>>& pkgs,
                         std::unordered_map<std::string, uint32_t>* outMap = nullptr) {
    pkgs.clear();
    if (outMap) outMap->clear();
    std::unordered_map<std::string, uint32_t> localMap;
    auto& pkgToApp = outMap ? *outMap : localMap;
    FILE* f = fopen("/data/system/packages.list", "re");
    if (!f) return false;
    char line[512];
    bool valid = true;
    while (fgets(line, sizeof(line), f)) {
        if (line[0] == '\n' || line[0] == '\r') continue;
        // Long records may have a long group list. Only parse the first chunk.
        if (!strchr(line, '\n')) {
            int c;
            do { c = fgetc(f); } while (c != EOF && c != '\n');
        }
        char* sp = strchr(line, ' ');
        if (!sp || sp == line) { valid = false; break; }
        *sp = '\0';
        const size_t nlen = size_t(sp - line);
        if (nlen == 0 || nlen >= HMA_PKG_NAME_MAX) continue;
        char* end = nullptr;
        errno = 0;
        const unsigned long uid = strtoul(sp + 1, &end, 10);
        if (errno == ERANGE || end == sp + 1 || uid > 0x7fffffffUL ||
            (*end != ' ' && *end != '\t' && *end != '\n' && *end != '\0')) {
            valid = false;
            break;
        }
        const uint32_t appRaw = uint32_t(uid) % HMA_USER_RANGE;
        if (appRaw < HMA_FIRST_APP_ID || appRaw >= HMA_FIRST_APP_ID + HMA_APP_ID_COUNT) continue;
        const uint32_t appId = appRaw - HMA_FIRST_APP_ID;
        std::string name(line, nlen);
        if (pkgToApp.emplace(name, appId).second)
            pkgs.emplace_back(std::move(name), appId);
        if (pkgs.size() > HMA_MAX_PACKAGES) { valid = false; break; }
    }
    valid = valid && !ferror(f) && pkgs.size() <= HMA_MAX_PACKAGES;
    return fclose(f) == 0 && valid;
}

struct ParentDirStat {
    uint32_t dev = 0;
    uint64_t ino = 0;
    uint8_t priority = 0; /* 0 = core data/app parent, 1 = optional ART profile parent */
    std::vector<hma_dirstat_entry> entries;
};

std::vector<std::vector<uint8_t>> packDirStatChunks(std::vector<ParentDirStat> parents,
                                                    bool* truncatedOut = nullptr) {
    if (truncatedOut) *truncatedOut = false;
    std::sort(parents.begin(), parents.end(), [](const ParentDirStat& a, const ParentDirStat& b) {
        if (a.priority != b.priority) return a.priority < b.priority;
        return a.dev != b.dev ? a.dev < b.dev : a.ino < b.ino;
    });
    std::vector<std::vector<uint8_t>> chunks;
    std::vector<uint8_t> cur;
    size_t usedParents = 0, usedEntries = 0;
    for (auto& p : parents) {
        if (p.ino == 0 || p.entries.empty()) continue;
        if (usedParents >= HMA_MAX_DIRSTAT_PARENTS) {
            if (truncatedOut) *truncatedOut = true;
            break;
        }
        std::sort(p.entries.begin(), p.entries.end(), [](const hma_dirstat_entry& a, const hma_dirstat_entry& b) {
            return a.app_id < b.app_id;
        });
        if (p.entries.size() > HMA_APP_ID_COUNT) {
            p.entries.resize(HMA_APP_ID_COUNT);
            if (truncatedOut) *truncatedOut = true;
        }
        if (usedEntries + p.entries.size() > HMA_MAX_DIRSTAT_TOTAL_ENTRIES) {
            if (truncatedOut) *truncatedOut = true;
            break;
        }
        const size_t blockBytes = sizeof(hma_dirstat_parent_hdr) + p.entries.size() * sizeof(hma_dirstat_entry);
        if (blockBytes > HMA_MAX_DIRSTAT_BLOB) {
            if (truncatedOut) *truncatedOut = true;
            continue;
        }
        if (!cur.empty() && cur.size() + blockBytes > HMA_MAX_DIRSTAT_BLOB) {
            chunks.push_back(std::move(cur));
            cur.clear();
        }
        const size_t pos = cur.size();
        cur.resize(pos + blockBytes);
        const hma_dirstat_parent_hdr hdr{p.dev, uint32_t(p.entries.size()), p.ino};
        memcpy(cur.data() + pos, &hdr, sizeof(hdr));
        memcpy(cur.data() + pos + sizeof(hdr), p.entries.data(), p.entries.size() * sizeof(hma_dirstat_entry));
        ++usedParents;
        usedEntries += p.entries.size();
    }
    if (!cur.empty()) chunks.push_back(std::move(cur));
    return chunks;
}

DataDirReport countAppDataDirs(const std::unordered_map<std::string, uint32_t>& pkgToApp) {
    using State = DataDirReport::State;
    if (pkgToApp.empty()) return {State::Complete, 0, {}};
    struct ParentAcc {
        uint8_t priority = 1;
        std::unordered_set<ApkKey, ApkKeyHash> seenChildren;
        std::unordered_map<uint32_t, uint32_t> appCounts;
    };
    std::unordered_set<ApkKey, ApkKeyHash> seen;
    std::unordered_map<ApkKey, ParentAcc, ApkKeyHash> parentMap;
    bool error = false, readBase = false;
    auto visit = [&](const std::string& path, bool optional, bool trackErr, const auto& consume) {
        DIR* d = opendir(path.c_str());
        if (!d) {
            if (trackErr && (!optional || errno != ENOENT)) error = true;
            return false;
        }
        struct stat pst{};
        ApkKey pkey{0, 0};
        if (fstat(dirfd(d), &pst) == 0 && S_ISDIR(pst.st_mode) && pst.st_ino != 0) {
            pkey = ApkKey{encodeKernelDev(pst.st_dev), uint64_t(pst.st_ino)};
        } else if (trackErr) {
            error = true;
        }
        bool finished = false;
        for (;;) {
            errno = 0;
            auto* ent = readdir(d);
            if (!ent) {
                finished = errno == 0;
                if (!finished && trackErr) error = true;
                break;
            }
            if (ent->d_name[0] != '.') consume(dirfd(d), pkey, ent->d_name);
        }
        if (closedir(d) != 0 && trackErr) error = true;
        return finished;
    };
    auto scanBase = [&](const std::string& base, bool countIntoTotal) {
        if (visit(base, !countIntoTotal, countIntoTotal, [&](int fd, const ApkKey& pkey, const char* name) {
            auto it = pkgToApp.find(name);
            if (it == pkgToApp.end()) return;
            struct stat st{};
            if (fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
                if (countIntoTotal) error = true;
            } else if (S_ISDIR(st.st_mode)) {
                const ApkKey ckey{encodeKernelDev(st.st_dev), uint64_t(st.st_ino)};
                if (countIntoTotal) seen.insert(ckey);
                if (pkey.ino != 0 && it->second < HMA_APP_ID_COUNT) {
                    auto& acc = parentMap[pkey];
                    if (countIntoTotal) acc.priority = 0;
                    if (acc.seenChildren.insert(ckey).second) {
                        auto& cnt = acc.appCounts[it->second];
                        if (cnt < UINT16_MAX) ++cnt;
                    }
                }
            }
        })) {
            if (countIntoTotal) readBase = true;
        }
    };
    auto scanUsers = [&](const std::string& root, bool countIntoTotal) {
        bool any = false;
        visit(root, true, countIntoTotal, [&](int, const ApkKey&, const char* name) {
            if (!isAllDigits(name)) return;
            any = true;
            scanBase(root + "/" + name, countIntoTotal);
        });
        return any;
    };
    const bool hadUsers = scanUsers("/data/user", true);
    scanUsers("/data/user_de", true);
    if (!hadUsers) scanBase("/data/data", true);
    /* Optional ART profile parent dirs (guarded by HMA_PARENT_DATA_DIR; excluded from data_dirs total) */
    scanUsers("/data/misc/profiles/cur", false);
    scanBase("/data/misc/profiles/ref", false);

    if ((!readBase && seen.empty()) || seen.size() > UINT32_MAX) return {};
    std::vector<ParentDirStat> parents;
    parents.reserve(parentMap.size());
    for (const auto& kv : parentMap) {
        ParentDirStat ps{};
        ps.dev = kv.first.dev;
        ps.ino = kv.first.ino;
        ps.priority = kv.second.priority;
        ps.entries.reserve(kv.second.appCounts.size());
        for (const auto& ac : kv.second.appCounts) {
            if (ac.second > 0)
                ps.entries.push_back(hma_dirstat_entry{uint16_t(ac.first), uint16_t(ac.second)});
        }
        if (!ps.entries.empty()) parents.push_back(std::move(ps));
    }
    bool truncated = false;
    auto chunks = packDirStatChunks(std::move(parents), &truncated);
    if (truncated) {
        error = true;
        fprintf(stderr, "hma_prio_sync: data dir_stats truncated (parents=%zu cap=%u)\n",
                parentMap.size(), unsigned(HMA_MAX_DIRSTAT_PARENTS));
    }
    return {error ? State::Partial : State::Complete, uint32_t(seen.size()), std::move(chunks)};
}

bool collectPackagesAndApks(std::vector<std::pair<std::string, uint32_t>>& pkgs,
                            std::vector<hma_apk_wire>& apks,
                            uint32_t* apkDirsOut = nullptr,
                            DataDirReport* dataDirsOut = nullptr,
                            std::vector<uint8_t>* apkDirStatsOut = nullptr) {
    if (apkDirStatsOut) apkDirStatsOut->clear();
    if (apkDirsOut) *apkDirsOut = 0;
    if (dataDirsOut) *dataDirsOut = {};
    pkgs.clear();
    apks.clear();
    std::unordered_map<std::string, uint32_t> pkgToApp;
    if (!collectPackagesList(pkgs, &pkgToApp)) return false;
    bool valid = true;
    if (dataDirsOut) *dataDirsOut = countAppDataDirs(pkgToApp);
    if (pkgToApp.empty()) return true;

    auto nextEntry = [&](DIR* dir) -> dirent* {
        if (!valid) return nullptr;
        errno = 0;
        auto* ent = readdir(dir);
        if (!ent && errno) valid = false;
        return ent;
    };
    auto& cache = globalAuxCache();
    const uint64_t curGen = ++cache.scanGen;
    std::vector<hma_apk_wire> apkList;
    std::vector<hma_apk_wire> soList;
    size_t soSeen = 0;  // Diagnostic count, independent of the bounded list.
    std::unordered_set<ApkKey, ApkKeyHash> installDirs;
    std::unordered_map<ApkKey, uint32_t, ApkKeyHash> topDirOwner;
    auto recordTopDir = [&](const ApkKey& topKey, uint32_t appId) {
        if (topKey.ino == 0 || appId >= HMA_APP_ID_COUNT) return;
        auto it = topDirOwner.find(topKey);
        if (it == topDirOwner.end()) topDirOwner.emplace(topKey, appId);
        else if (it->second != appId) it->second = UINT32_MAX; /* ambiguous multi-app top dir */
    };

    auto toKey = [](const struct stat& st) -> DirStatKey {
        return DirStatKey{uint64_t(st.st_dev), uint64_t(st.st_ino),
                          int64_t(st.st_mtim.tv_sec), int64_t(st.st_mtim.tv_nsec)};
    };

    auto scanPkgDir = [&](const std::string& dirPath, uint32_t appId, const ApkKey& topKey) {
        struct stat dst{};
        if (lstat(dirPath.c_str(), &dst) != 0) {
            if (errno != ENOENT && errno != ENOTDIR) valid = false;
            return;
        }
        if (!S_ISDIR(dst.st_mode)) return;
        const DirStatKey dkey = toKey(dst);

        const std::string arm64 = dirPath + "/lib/arm64";
        struct stat lst{};
        const bool hasLib = (lstat(arm64.c_str(), &lst) == 0 && S_ISDIR(lst.st_mode));
        const DirStatKey lkey = hasLib ? toKey(lst) : DirStatKey{};

        auto cit = cache.dirCache.find(dirPath);
        if (cit != cache.dirCache.end() &&
            cit->second.appId == appId &&
            cit->second.dirKey == dkey &&
            cit->second.hasLibDir == hasLib &&
            (!hasLib || cit->second.libKey == lkey) &&
            (cit->second.sos.size() == cit->second.soSeen || soList.size() >= HMA_MAX_APKS)) {
            cit->second.seenGen = curGen;
            for (const auto& a : cit->second.apks) {
                if (apkList.size() >= HMA_MAX_APKS) { valid = false; return; }
                apkList.push_back(a);
            }
            soSeen += cit->second.soSeen;
            for (const auto& s : cit->second.sos) {
                if (soList.size() < HMA_MAX_APKS)
                    soList.push_back(s);
            }
            if (!cit->second.apks.empty()) recordTopDir(topKey, appId);
            return;
        }

        PkgDirCacheEntry entry{};
        entry.appId = appId;
        entry.dirKey = dkey;
        entry.hasLibDir = hasLib;
        entry.libKey = lkey;
        entry.seenGen = curGen;

        DIR* d = opendir(dirPath.c_str());
        if (!d) {
            if (errno != ENOENT && errno != ENOTDIR) valid = false;
            return;
        }
        while (auto* ent = nextEntry(d)) {
            const char* n = ent->d_name;
            const size_t nl = strlen(n);
            if (nl > 4 && strcmp(n + nl - 4, ".apk") == 0) {
                struct stat st{};
                if (fstatat(dirfd(d), n, &st, AT_SYMLINK_NOFOLLOW) != 0) {
                    if (errno != ENOENT) { valid = false; break; }
                    continue;
                }
                if (S_ISREG(st.st_mode)) {
                    const hma_apk_wire rec{encodeKernelDev(st.st_dev), appId, uint64_t(st.st_ino)};
                    if (apkList.size() >= HMA_MAX_APKS) { valid = false; break; }
                    apkList.push_back(rec);
                    entry.apks.push_back(rec);
                }
            }
        }
        closedir(d);

        if (valid && hasLib) {
            DIR* ld = opendir(arm64.c_str());
            if (ld) {
                while (auto* le = nextEntry(ld)) {
                    const size_t ll = strlen(le->d_name);
                    if (ll > 3 && strcmp(le->d_name + ll - 3, ".so") == 0) {
                        struct stat st{};
                        if (fstatat(dirfd(ld), le->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
                            if (errno != ENOENT) { valid = false; break; }
                            continue;
                        }
                        if (S_ISREG(st.st_mode)) {
                            ++soSeen;
                            ++entry.soSeen;
                            const hma_apk_wire rec{encodeKernelDev(st.st_dev), appId, uint64_t(st.st_ino)};
                            if (entry.sos.size() < HMA_MAX_APKS)
                                entry.sos.push_back(rec);
                            if (soList.size() < HMA_MAX_APKS)
                                soList.push_back(rec);
                        }
                    }
                }
                closedir(ld);
            } else if (errno != ENOENT && errno != ENOTDIR) valid = false;
        }
        if (valid) {
            if (!entry.apks.empty()) recordTopDir(topKey, appId);
            cache.dirCache[dirPath] = std::move(entry);
        }
    };

    auto matchAndScan = [&](const std::string& parent, const char* entry, const ApkKey& topKey) {
        const char* dash = strchr(entry, '-');
        if (!dash || dash == entry) return;
        auto it = pkgToApp.find(std::string(entry, size_t(dash - entry)));
        if (it != pkgToApp.end())
            scanPkgDir(parent + "/" + entry, it->second, topKey);
    };

    DIR* appRoot = opendir("/data/app");
    if (!appRoot) return false;
    struct stat appRootSt{};
    const bool hasAppRootSt = (fstat(dirfd(appRoot), &appRootSt) == 0 && S_ISDIR(appRootSt.st_mode) && appRootSt.st_ino != 0);
    if (!hasAppRootSt) valid = false;
    while (auto* ent = nextEntry(appRoot)) {
        const char* n = ent->d_name;
        if (n[0] == '.') continue;
        struct stat topSt{};
        ApkKey topKey{0, 0};
        if (fstatat(dirfd(appRoot), n, &topSt, AT_SYMLINK_NOFOLLOW) == 0) {
            if (S_ISDIR(topSt.st_mode))
                topKey = ApkKey{encodeKernelDev(topSt.st_dev), uint64_t(topSt.st_ino)};
        } else if (errno != ENOENT && errno != ENOTDIR) {
            valid = false;
            break;
        }
        if (n[0] == '~' && n[1] == '~') {
            const std::string sub = std::string("/data/app/") + n;
            DIR* sd = opendir(sub.c_str());
            if (sd) {
                while (auto* se = nextEntry(sd)) {
                    if (se->d_name[0] != '.') matchAndScan(sub, se->d_name, topKey);
                }
                closedir(sd);
            } else if (errno != ENOENT && errno != ENOTDIR) valid = false;
        } else {
            matchAndScan("/data/app", n, topKey);
        }
    }
    if (closedir(appRoot) != 0 || !valid) return false;
    for (auto it = cache.dirCache.begin(); it != cache.dirCache.end(); ) {
        if (it->second.seenGen != curGen) {
            it = cache.dirCache.erase(it);
            continue;
        }
        const auto& entry = it->second;
        if (!entry.apks.empty() && apkDirsOut)
            installDirs.insert(ApkKey{encodeKernelDev(dev_t(entry.dirKey.dev)), entry.dirKey.ino});
        ++it;
    }
    if (apkDirStatsOut && hasAppRootSt && !topDirOwner.empty()) {
        std::unordered_map<uint32_t, uint32_t> appCounts;
        for (const auto& kv : topDirOwner) {
            if (kv.second < HMA_APP_ID_COUNT) {
                auto& cnt = appCounts[kv.second];
                if (cnt < UINT16_MAX) ++cnt;
            }
        }
        if (!appCounts.empty()) {
            ParentDirStat ps{};
            ps.dev = encodeKernelDev(appRootSt.st_dev);
            ps.ino = uint64_t(appRootSt.st_ino);
            ps.entries.reserve(appCounts.size());
            for (const auto& ac : appCounts)
                ps.entries.push_back(hma_dirstat_entry{uint16_t(ac.first), uint16_t(ac.second)});
            auto chunks = packDirStatChunks({std::move(ps)});
            if (!chunks.empty()) *apkDirStatsOut = std::move(chunks[0]);
        }
    }

    /* Prioritize all *.apk files first; append .so files within remaining HMA_MAX_APKS budget. */
    apks = std::move(apkList);
    const size_t room = HMA_MAX_APKS - apks.size();
    const size_t takeSo = std::min(soList.size(), room);
    apks.insert(apks.end(), soList.begin(), soList.begin() + std::ptrdiff_t(takeSo));
    if (takeSo < soSeen) {
        fprintf(stderr, "hma_prio_sync: scan: APK=%zu SO_seen=%zu SO_selected=%zu SO_omitted=%zu cap=%u\n",
                apks.size() - takeSo, soSeen, takeSo, soSeen - takeSo, unsigned(HMA_MAX_APKS));
    }
    if (apkDirsOut) *apkDirsOut = uint32_t(installDirs.size());
    return true;
}

// A main-policy ACK and a successful auxiliary refresh are distinct results.
// Report the latter to the foreground client without changing the ACK format.
bool pushApksIncremental(GenlClient& nl, const std::vector<hma_apk_wire>& apks,
                         uint32_t apkDirCount = 0,
                         const std::vector<uint8_t>* apkDirStats = nullptr) {
    auto& st = globalApkState();
    const std::vector<uint8_t> emptyStats;
    const auto& curStats = apkDirStats ? *apkDirStats : emptyStats;
    if (st.baseSynced) {
        std::unordered_map<ApkKey, uint32_t, ApkKeyHash> nextMap;
        nextMap.reserve(apks.size() * 2 + 16);
        std::vector<hma_apk_wire> adds;
        std::vector<hma_apk_del_wire> dels;
        for (const auto& rec : apks) {
            const ApkKey k{rec.dev, rec.ino};
            nextMap[k] = rec.app_id;
            auto it = st.active.find(k);
            if (it == st.active.end() || it->second != rec.app_id)
                adds.push_back(rec);
        }
        for (const auto& kv : st.active) {
            if (nextMap.find(kv.first) == nextMap.end())
                dels.push_back(hma_apk_del_wire{kv.first.dev, 0u, kv.first.ino});
        }
        const bool metaChanged = (st.lastApkDirCount != apkDirCount ||
                                  st.lastApkDirStats != curStats);
        if (adds.empty() && dels.empty() && !metaChanged)
            return true;
        if ((adds.empty() && dels.empty()) ||
            (adds.size() + dels.size() <= 256 &&
             adds.size() + dels.size() < apks.size())) {
            if (nl.patchApks(adds, dels, apkDirCount, &curStats, metaChanged)) {
                st.active = std::move(nextMap);
                st.lastApkDirCount = apkDirCount;
                st.lastApkDirStats = curStats;
                return true;
            }
        }
    }
    if (!nl.pushApks(apks, apkDirCount, &curStats)) {
        st.reset();
        return false;
    }
    st.active.clear();
    st.active.reserve(apks.size() * 2 + 16);
    for (const auto& rec : apks)
        st.active[ApkKey{rec.dev, rec.ino}] = rec.app_id;
    st.lastApkDirCount = apkDirCount;
    st.lastApkDirStats = curStats;
    st.baseSynced = true;
    return true;
}

void updateModulePropDescription(const std::string& configPath, const std::string& desc) {
    if (configPath.empty() || desc.find_first_of("\r\n")!=desc.npos) return;
    const auto slash=configPath.rfind('/');
    const auto file=configPath.substr(0,slash==configPath.npos ? 0 : slash+1)+"module.prop";
    struct stat before{};
    if (lstat(file.c_str(),&before) || !S_ISREG(before.st_mode) || before.st_nlink!=1 ||
        before.st_uid!=geteuid() || before.st_gid!=getegid() || (before.st_mode & 07777)!=0644)
        return;
    std::string text;
    if (!readControl(file,text,8192)) return;
    size_t pos=0, start=text.npos, end=0;
    unsigned ids=0;
    while (pos<text.size()) {
        const auto nl=text.find('\n',pos);
        const auto stop=nl==text.npos ? text.size() : nl;
        const auto e=stop>pos && text[stop-1]=='\r' ? stop-1 : stop;
        const std::string_view line(text.data()+pos,e-pos);
        if (line.substr(0,3)=="id=") {
            if (line!="id=hma_prio_shield") return;
            ++ids;
        }
        if (line.substr(0,12)=="description=") {
            if (start!=text.npos) return;
            start=pos+12;
            end=e;
        }
        pos=stop+1;
    }
    if (ids!=1 || start==text.npos || text.compare(start,end-start,desc)==0) return;
    text.replace(start,end-start,desc);
    struct stat now{};
    if (text.size()>8192 || lstat(file.c_str(),&now) || before.st_dev!=now.st_dev ||
        before.st_ino!=now.st_ino || before.st_ctim.tv_sec!=now.st_ctim.tv_sec ||
        before.st_ctim.tv_nsec!=now.st_ctim.tv_nsec) return;
    if (!atomicWriteFile(file,text)) perror("module.prop");
}

// Inform the user of logical failures without turning a successful command
// into another transport retry. Do not alter the main-table ACK.
const char* syncAuxKernelTables(GenlClient& nl, const char*& notice, bool forceFullApk = false, bool skipPackages = false) {
    notice=nullptr;
    if (!nl.connected() && !nl.connect()) return "辅助接口连接失败";
    std::vector<std::pair<std::string, uint32_t>> pkgs;
    std::vector<hma_apk_wire> apks;
    uint32_t apkDirCount = 0;
    auto data = skipPackages ? globalAuxCache().jointData : DataDirReport{};
    std::vector<uint8_t> apkDirStats;
    const bool available = collectPackagesAndApks(pkgs, apks, &apkDirCount, skipPackages ? nullptr : &data, &apkDirStats);
    // This readout describes the scan, even if no file records changed.
    saveAppDirs(available ? std::to_string(apkDirCount) : "unavailable", data.label());
    const bool packagesOk = available && (skipPackages || nl.pushPackages(pkgs, data.count, &data.dirStatChunks));
    if (forceFullApk) globalApkState().reset();
    const bool apksOk = packagesOk && pushApksIncremental(nl, apks, apkDirCount, &apkDirStats);
    DirRefreshReport rep{};
    std::vector<uint32_t> discoveredUsers;
    {
        auto scanUserIds = [&](const char* root) {
            DIR* d = opendir(root);
            if (!d) return;
            while (auto* ent = readdir(d)) {
                if (!isAllDigits(ent->d_name)) continue;
                char* end = nullptr;
                errno = 0;
                const unsigned long v = strtoul(ent->d_name, &end, 10);
                if (errno == 0 && end && *end == '\0' && v <= 0x7fffffffUL) {
                    const uint32_t u = uint32_t(v);
                    if (std::find(discoveredUsers.begin(), discoveredUsers.end(), u) == discoveredUsers.end() &&
                        discoveredUsers.size() < HMA_MAX_DIR_USERS)
                        discoveredUsers.push_back(u);
                }
            }
            closedir(d);
        };
        scanUserIds("/data/user");
        scanUserIds("/data/user_de");
        scanUserIds("/data/misc/profiles/cur");
    }
    const bool dirsOk = nl.refreshDirs(&rep, &discoveredUsers);
    if (dirsOk && !rep.ok) {
        notice="目录刷新回执不完整";
        fprintf(stderr,"hma_prio_sync: %s\n",notice);
    } else if (dirsOk && rep.errors) {
        notice="目录刷新有错误";
    } else if (available && data.state != DataDirReport::State::Complete) {
        notice = (data.state == DataDirReport::State::Partial)
                 ? "数据目录统计不完整"
                 : "数据目录统计不可用";
    }
    if (dirsOk && rep.ok && (rep.errors > 0 || rep.pruned > 0)) {
        fprintf(stderr, "hma_prio_sync: dir_refresh added=%u pruned=%u errors=%u total=%u detail=%s\n",
                rep.added, rep.pruned, rep.errors, rep.total, rep.detail.c_str());
    }
    // Re-resolve the family on the next use after any failed Netlink operation.
    // A local scan failure skips both pushes and alone does not taint the socket.
    if (!dirsOk || (available && (!packagesOk || !apksOk))) {
        if (!apksOk) globalApkState().reset();
        nl.disconnect();
    }
    if (!available) return "辅助数据读取失败或超限";
    if (!packagesOk) return "包表提交失败";
    if (!apksOk) return "APK 表提交失败";
    if (!dirsOk) return "目录刷新失败";
    return nullptr;
}

// A separate lock in the private runtime directory serializes all writers.
constexpr const char* pidFile = "/dev/.hma_prio_sync.pid";

bool prepareRuntime() {
    if (mkdir(runtime.c_str(), 0700) && errno != EEXIST) return false;
    return privateStatsDir();
}
class Exclusive {
    int fd_ = -1;
public:
    ~Exclusive() { if (fd_ >= 0) close(fd_); }
    bool acquire(const char* name) {
        fd_ = open((runtime + "/" + name).c_str(), O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);
        return fd_ >= 0 && flock(fd_,LOCK_EX|LOCK_NB) == 0;
    }
};

// Read simple key/value data; never execute the configuration as root.
bool configuredMode(const std::string& path, uint8_t fallback, uint8_t& mode) {
    mode = fallback;
    if (path.empty()) return true;
    std::string content;
    errno = 0;
    if (!readControl(path, content, 4096)) return errno == ENOENT;
    std::string_view text(content);
    bool seen = false;
    while (!text.empty()) {
        auto e = text.find('\n');
        auto line = text.substr(0,e);
        text.remove_prefix(e == text.npos ? text.size() : e+1);
        line = line.substr(0, line.find('#'));
        auto start = line.find_first_not_of(" \t\r");
        if (start == line.npos) continue;
        line = line.substr(start, line.find_last_not_of(" \t\r") - start + 1);
        if (seen || (line != "ISOLATED_UNION=0" && line != "ISOLATED_UNION=1")) return false;
        mode = line.back() == '1' ? HMA_ISOLATED_UNION : HMA_ISOLATED_OFF;
        seen = true;
    }
    return seen;
}

bool explicitShutdown(const std::string& scope) {
    if (scope.empty()) return false;
    std::string active;
    return readSwitch(scope)==Switch::Off ||
        (readControl(scope+"/active",active) && isExactOff(active.data(),active.size()));
}

bool cleared(GenlClient& nl) {
    KernelStatus st{};
    return nl.clearPolicy() && nl.queryStatus(st) && st.complete && !st.enabled &&
           st.callerCount == 0 && st.hiddenPairs == 0 && st.generation.empty() &&
           st.pkgCount == 0 && st.apkCount == 0;
}

void revokeAck(const std::string& scope, DaemonLease& lease) {
    if (!lease.current(scope)) return;
    const auto path = scope + "/kernel_ack";
    if (atomicWriteFile(path, "ERROR\n")) return;
    if (lease.current(scope) && unlink(path.c_str()) != 0 && errno != ENOENT) lease.release();
}

bool stillSelected(const std::string& scope, const SnapshotInfo& snap) {
    if (readSwitch(scope) != snap.flag) return false;
    if (snap.flag == Switch::Off) return true;
    std::string now;
    return readControl(scope + "/active", now) && now == snap.active;
}

Result syncOnce(GenlClient& nl, const std::string& scope, DaemonLease& lease,
                std::string& key, uint8_t mode, bool force, bool onlyOff = false,
                bool* jointPkgOut = nullptr) {
    if (jointPkgOut) *jointPkgOut = false;
    if (scope.empty()) return Result::Missing;
    if (!lease.current(scope)) {
        key.clear();
        if (!lease.ensure(scope)) return Result::Lease;
        // A previous daemon's acknowledgement cannot certify this new lease.
        revokeAck(scope, lease);
        if (!lease.current(scope)) return Result::Lease;
    }
    const auto ack = scope + "/kernel_ack";
    SnapshotInfo snap{};
    const auto input = loadSnapshot(scope, force ? std::string() : key, mode, snap);
    if (onlyOff && input != Result::Off) return Result::Config;
    if (input == Result::Cached) return input;
    if (input != Result::Off && input != Result::Applied) {
        if (!key.empty()) revokeAck(scope,lease);
        key.clear();
        return input;
    }
    key.clear();
    if (!nl.connected() && !nl.connect()) {
        revokeAck(scope,lease);
        return Result::Connect;
    }
    auto fail = [&](Result error) {
        if (!lease.current(scope)) return Result::Lease;
        revokeAck(scope,lease);
        if (!lease.current(scope)) return Result::Lease;
        if (!cleared(nl) && !(nl.connect() && lease.current(scope) && cleared(nl))) return Result::Clear;
        return error;
    };
    if (!lease.current(scope)) return Result::Lease;
    if (!stillSelected(scope,snap)) { revokeAck(scope,lease); return Result::Session; }
    if (input == Result::Off) {
        if (!cleared(nl)) { revokeAck(scope,lease); return Result::Clear; }
        if (!lease.current(scope)) return Result::Lease;
        if (!stillSelected(scope,snap)) { revokeAck(scope,lease); return Result::Session; }
        if (!atomicWriteFile(ack,"OFF\n")) { revokeAck(scope,lease); return Result::Ack; }
        return Result::Off;
    }
    KernelStatus pre{}, st{};
    if (!nl.queryStatus(pre) || !pre.complete) {
        // A diagnostic failure alone is not authorization to clear an active table.
        revokeAck(scope,lease);
        return Result::Verify;
    }
    if ((pre.hooksMask & HMA_HOOKS_ALL) != HMA_HOOKS_ALL) return fail(Result::Hooks);
    if (!lease.current(scope)) return Result::Lease;
    bool pushed = false;
    if (!snap.rows.empty()) {
        std::vector<std::pair<std::string, uint32_t>> jointPkgs;
        std::unordered_map<std::string, uint32_t> jointPkgMap;
        if (collectPackagesList(jointPkgs, &jointPkgMap)) {
            const auto data = countAppDataDirs(jointPkgMap);
            if (nl.pushPolicyAndPackages(snap.generation, snap.rows, mode, jointPkgs, data.count, &data.dirStatChunks)) {
                globalAuxCache().jointData = data;
                pushed = true;
                if (jointPkgOut) *jointPkgOut = true;
            }
        }
    }
    if (!pushed && !nl.pushPolicy(snap.generation,snap.rows,mode)) return fail(Result::Commit);
    if (!nl.queryStatus(st) || !st.complete || (st.hooksMask & HMA_HOOKS_ALL) != HMA_HOOKS_ALL)
        return fail(Result::Verify);
    const bool empty = snap.rows.empty();
    if (st.callerCount != snap.rows.size() ||
        (empty ? (st.enabled || !st.generation.empty() || st.hiddenPairs != 0 || st.pkgCount || st.apkCount)
               : (!st.enabled || st.generation != snap.generation || st.isolatedMode != mode)))
        return fail(Result::Verify);
    if (!lease.current(scope)) return Result::Lease;
    if (!stillSelected(scope,snap)) { revokeAck(scope,lease); return Result::Session; }
    char line[256];
    int n = snprintf(line, sizeof(line), "%s %s %s %u 0x%x %u\n",snap.bootId.c_str(),
        snap.serverStart.c_str(),snap.generation.c_str(),st.callerCount,st.hooksMask,unsigned(st.isolatedMode));
    if (n <= 0 || size_t(n) >= sizeof(line) || !atomicWriteFile(ack,line)) return fail(Result::Ack);
    if (!lease.current(scope)) return Result::Lease;
    key = snap.key;
    printf("generation=%s callers=%u configured=%u running=%u\n",snap.generation.c_str(),
           st.callerCount,unsigned(mode),unsigned(st.isolatedMode));
    fflush(stdout);
    return empty ? Result::Empty : Result::Applied;
}

// A request has its own correlation token even if active has the same generation.
// Only the foreground Action waits. The daemon uses inotify and sleeps when idle.
int refresh() {
    Exclusive client;
    if (!client.acquire("client")) {
        fprintf(stderr,"另一次刷新正在进行或无法取得请求锁\n");
        return 3;
    }
    timespec t{};
    if (clock_gettime(CLOCK_MONOTONIC,&t)) return 1;
    const auto token = std::to_string(getpid()) + "-" + std::to_string(t.tv_sec) + "-" + std::to_string(t.tv_nsec);
    const auto req = runtime + "/request";
    // Install the watch before posting. A reply is published with rename().
    const int fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    if (fd < 0) return 1;
    if (inotify_add_watch(fd,runtime.c_str(),IN_MOVED_TO|IN_MOVE_SELF|IN_DELETE_SELF)<0 ||
        !atomicWriteFile(req,token)) {
        close(fd);
        return 1;
    }
    constexpr int64_t timeoutMs = 20000;
    const int64_t deadline = int64_t(t.tv_sec)*1000 + t.tv_nsec/1000000 + timeoutMs;
    int rc = 1;
    for (;;) {
        std::string reply;
        if (readControl(runtime+"/reply",reply,512) && reply.compare(0,token.size()+1,token+" ")==0) {
            const auto result = reply.substr(token.size()+1);
            printf("%s\n", result.c_str());
            rc = result.compare(0,3,"OK ") == 0 ? 0 : 1;
            break;
        }
        if (clock_gettime(CLOCK_MONOTONIC,&t)) break;
        const int64_t remaining = deadline - int64_t(t.tv_sec)*1000 - t.tv_nsec/1000000;
        if (remaining <= 0) { rc = 4; break; }
        pollfd watcher{fd,POLLIN,0};
        int ready = poll(&watcher,1,int(remaining));
        if (ready < 0 && errno == EINTR) continue;
        if (!ready) continue; // final read covers a concurrent publication
        if (ready < 0 || !(watcher.revents & POLLIN)) break;
        alignas(inotify_event) char events[4096];
        const ssize_t len = read(fd,events,sizeof(events));
        if (len < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (len <= 0) break;
        bool lost = false;
        for (ssize_t off=0;off<len;) {
            auto* ev = reinterpret_cast<const inotify_event*>(events+off);
            if (ev->mask & (IN_IGNORED|IN_MOVE_SELF|IN_DELETE_SELF)) lost = true;
            off += sizeof(*ev)+ev->len;
        }
        if (lost) break;
    }
    close(fd);
    std::string current;
    if (readControl(req,current,96) && current==token) unlink(req.c_str());
    if (rc==4) fprintf(stderr,"等待本次确认超时，结果未知\n");
    return rc;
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

bool readMountinfoHash(int fd, uint64_t& outHash) {
    if (fd < 0) return false;
    if (lseek(fd, 0, SEEK_SET) < 0) return false;
    std::string data;
    char buf[4096];
    for (;;) {
        const ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) break;
        data.append(buf, size_t(n));
        if (data.size() > 1024 * 1024) break;
    }
    outHash = fnv1a64(data);
    return true;
}

int runDaemon(uint8_t fallback, const std::string& config) {
    closeInheritedFds();
    Exclusive writer;
    if (!writer.acquire("writer")) return 3;
    sigset_t mask;
    sigemptyset(&mask);
    for (int sig : {SIGINT,SIGTERM,SIGHUP}) sigaddset(&mask,sig);
    if (sigprocmask(SIG_BLOCK,&mask,nullptr)) return 1;
    const int sigfd = signalfd(-1,&mask,SFD_CLOEXEC|SFD_NONBLOCK);
    const int ifd = inotify_init1(IN_CLOEXEC|IN_NONBLOCK);
    if (sigfd < 0 || ifd < 0) return 1;
    const int control = inotify_add_watch(ifd,runtime.c_str(),IN_MOVED_TO);
    if (control < 0 || !atomicWriteFile(pidFile,std::to_string(getpid())+"\n")) return 1;
    GenlClient nl;
    DaemonLease lease;
    std::string scope, key, token;
    struct WatchedNode {
        int wd = -1;
        uint64_t dev = 0;
        uint64_t ino = 0;
    };
    auto statPathNode = [](const char* path, uint64_t& devOut, uint64_t& inoOut) -> bool {
        struct stat st{};
        if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode)) return false;
        devOut = uint64_t(st.st_dev);
        inoOut = uint64_t(st.st_ino);
        return true;
    };
    auto ensureDirWatch = [&](WatchedNode& node, const char* path, uint32_t mask) {
        uint64_t curDev = 0, curIno = 0;
        const bool exists = statPathNode(path, curDev, curIno);
        if (node.wd >= 0 && (!exists || node.dev != curDev || node.ino != curIno)) {
            inotify_rm_watch(ifd, node.wd);
            node = {};
        }
        if (node.wd < 0 && exists) {
            const int nwd = inotify_add_watch(ifd, path, mask);
            if (nwd >= 0) {
                node.wd = nwd;
                node.dev = curDev;
                node.ino = curIno;
            }
        }
    };
    int misc = -1, wd = -1, failures = 0;
    WatchedNode wdData{}, wdSys{}, wdApp{}, wdUser{}, wdUserDe{}, wdProf{};
    std::unordered_map<std::string, WatchedNode> dataPathToWd;
    std::unordered_map<int, std::string> dataWdToPath;
    auto refreshDataSubWatches = [&]() {
        std::unordered_set<std::string> wanted;
        auto addUserSubdirs = [&](const char* root) {
            bool any = false;
            DIR* d = opendir(root);
            if (!d) return false;
            while (auto* ent = readdir(d)) {
                if (!isAllDigits(ent->d_name)) continue;
                any = true;
                if (wanted.size() < HMA_MAX_DIRSTAT_PARENTS)
                    wanted.insert(std::string(root) + "/" + ent->d_name);
            }
            closedir(d);
            return any;
        };
        const bool hadUsers = addUserSubdirs("/data/user");
        addUserSubdirs("/data/user_de");
        if (!hadUsers && wanted.size() < HMA_MAX_DIRSTAT_PARENTS) wanted.insert("/data/data");
        addUserSubdirs("/data/misc/profiles/cur");
        if (wanted.size() < HMA_MAX_DIRSTAT_PARENTS) wanted.insert("/data/misc/profiles/ref");

        for (auto it = dataPathToWd.begin(); it != dataPathToWd.end(); ) {
            uint64_t curDev = 0, curIno = 0;
            const bool keep = wanted.find(it->first) != wanted.end() &&
                              statPathNode(it->first.c_str(), curDev, curIno) &&
                              it->second.dev == curDev && it->second.ino == curIno;
            if (!keep) {
                inotify_rm_watch(ifd, it->second.wd);
                dataWdToPath.erase(it->second.wd);
                it = dataPathToWd.erase(it);
            } else {
                ++it;
            }
        }
        constexpr uint32_t kSubMask = IN_CREATE | IN_DELETE | IN_MOVED_TO | IN_MOVED_FROM | IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF;
        for (const auto& path : wanted) {
            if (dataPathToWd.find(path) != dataPathToWd.end()) continue;
            uint64_t curDev = 0, curIno = 0;
            if (!statPathNode(path.c_str(), curDev, curIno)) continue;
            const int swd = inotify_add_watch(ifd, path.c_str(), kSubMask);
            if (swd >= 0) {
                auto oldIt = dataWdToPath.find(swd);
                if (oldIt != dataWdToPath.end() && oldIt->second != path)
                    dataPathToWd.erase(oldIt->second);
                dataPathToWd[path] = WatchedNode{swd, curDev, curIno};
                dataWdToPath[swd] = path;
            }
        }
    };
    int mountFd = open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC);
    uint64_t lastMountHash = 0;
    if (mountFd >= 0) readMountinfoHash(mountFd, lastMountHash);
    constexpr int64_t kAuxDebounceMs = 400;
    constexpr int64_t kAuxMaxDebounceMs = 2000;
    int64_t auxDebounceAt = 0;
    int64_t auxMaxWaitAt = 0;
    int previous = -1;
    bool force = false;
    bool request = true;
    bool auxDirty = true;
    bool nonempty = false;
    // Limit work on a persistent fault. Do not shorten any R4 backoff.
    constexpr unsigned maxAuxRetries = 4;
    unsigned auxFailures = 0;
    std::string lastAuxError;
    for (;;) {
        std::string id;
        bool manual = request && readControl(runtime+"/request",id,96) && !id.empty() && id != token;
        if (manual) token = id;
        auto refreshAllAuxWatches = [&]() {
            ensureDirWatch(wdData, "/data", IN_CREATE|IN_DELETE|IN_MOVED_TO|IN_MOVED_FROM|IN_ATTRIB);
            ensureDirWatch(wdSys, "/data/system", IN_MOVED_TO|IN_CLOSE_WRITE|IN_CREATE|IN_ATTRIB|IN_DELETE_SELF|IN_MOVE_SELF);
            ensureDirWatch(wdApp, "/data/app", IN_CREATE|IN_MOVED_TO|IN_DELETE|IN_MOVED_FROM|IN_ATTRIB|IN_DELETE_SELF|IN_MOVE_SELF);
            ensureDirWatch(wdUser, "/data/user", IN_CREATE|IN_DELETE|IN_MOVED_TO|IN_MOVED_FROM|IN_ATTRIB|IN_DELETE_SELF|IN_MOVE_SELF);
            ensureDirWatch(wdUserDe, "/data/user_de", IN_CREATE|IN_DELETE|IN_MOVED_TO|IN_MOVED_FROM|IN_ATTRIB|IN_DELETE_SELF|IN_MOVE_SELF);
            ensureDirWatch(wdProf, "/data/misc/profiles/cur", IN_CREATE|IN_DELETE|IN_MOVED_TO|IN_MOVED_FROM|IN_ATTRIB|IN_DELETE_SELF|IN_MOVE_SELF);
            refreshDataSubWatches();
        };
        if (misc < 0) misc = inotify_add_watch(ifd,"/data/misc",IN_CREATE|IN_MOVED_TO|IN_DELETE|IN_MOVED_FROM);
        refreshAllAuxWatches();
        const auto root = findActiveHmaDir();
        const auto next = root.empty() ? std::string() : root+"/uid_scope";
        if (scope != next) {
            if (wd >= 0) inotify_rm_watch(ifd,wd);
            wd = -1;
            lease.release();
            key.clear();
            scope = next;
            auxDirty = true;
            nonempty = false;
        }
        if (wd < 0 && !scope.empty())
            wd = inotify_add_watch(ifd,scope.c_str(),IN_MOVED_TO|IN_CREATE|IN_CLOSE_WRITE|
                                   IN_DELETE|IN_MOVED_FROM|IN_DELETE_SELF|IN_MOVE_SELF);
        uint8_t mode = fallback;
        const bool valid = configuredMode(config,fallback,mode);
        // A malformed optional config must never suppress an explicit shutdown.
        const bool shutdown = !valid && explicitShutdown(scope);
        bool jointPkgSynced = false;
        Result r = (valid || shutdown) ? syncOnce(nl,scope,lease,key,mode,manual||force,!valid,&jointPkgSynced) : Result::Config;
        if (r == Result::Empty || r == Result::Off) {
            unlink(appDirsFile.c_str());
            nonempty = false;
            auxDirty = true;
        } else if (r == Result::Applied) {
            nonempty = true;
        } else if (r != Result::Cached) {
            auxDirty = true;
        }
        if (manual || force || !nonempty || r != Result::Cached) {
            auxFailures = 0;
            lastAuxError.clear();
        }
        const char* auxError = nullptr;
        bool auxRecovered = false, auxChecked = false;
        const char* notice=nullptr;
        if (nonempty && (auxDirty || manual || force) &&
            (r == Result::Applied || r == Result::Cached)) {
            // A fresh event after exhaustion already requested a new scan.
            if (auxFailures > maxAuxRetries) {
                auxFailures = 0;
                lastAuxError.clear();
            }
            auxChecked=true;
            auxError = syncAuxKernelTables(nl, notice, manual || force, jointPkgSynced);
            if (auxError) {
                if (manual || force || lastAuxError != auxError) {
                    fprintf(stderr, "hma_prio_sync: %s\n", auxError);
                    lastAuxError = auxError;
                }
                ++auxFailures;
                if (auxFailures > maxAuxRetries)
                    fprintf(stderr, "hma_prio_sync: 辅助同步连续失败，已停止本轮定时重试\n");
            } else {
                auxRecovered = !notice && auxFailures != 0;
                lastAuxError.clear();
                auxFailures = 0;
            }
            auxDirty = auxError && auxFailures <= maxAuxRetries;
        }
        if (r == Result::Config && !key.empty()) {
            revokeAck(scope,lease);
            key.clear();
        }
        if (int(r)!=previous || manual || force || auxRecovered) {
            const char* detail = notice && !auxError ? "（目录刷新未确认）" : auxError ? "（仅主表，辅助同步失败）" :
                                 auxRecovered ? "（辅助同步已恢复）" : "";
            printf("sync %s%s\n", describe(r), detail);
            fflush(stdout);
            previous = int(r);
        }
        if (r!=Result::Cached || auxChecked) {
            const char* label=auxError ? auxError : notice;
            if (!label) {
                if (r==Result::Empty) label="当前无规则";
                else if (r==Result::Off) label="已关闭";
                else if (auxChecked) label="主表及辅助请求完成";
                else if (r==Result::Applied) label="主表更新完成";
                else label=describe(r);
            }
            updateModulePropDescription(config,std::string("最近同步 · ")+label);
        }
        if (manual) {
            auto reply = id + (success(r) && !auxError && !notice ? " OK " : " ERROR ") + describe(r);
            if (auxError) reply += std::string("（仅主表），") + auxError;
            if (notice) reply += std::string("，")+notice;
            if (valid) reply += "  configured=" + std::to_string(mode);
            else if (r == Result::Off) reply += "  config.conf 无效，已按关闭指令处理";
            if (!atomicWriteFile(runtime+"/reply",reply)) perror("reply");
        }
        force = request = false;
        if (!success(r) && !waitForInput(r)) nl.disconnect();
        const bool retry = wd < 0 || misc < 0 || (!success(r) && !waitForInput(r)) ||
                           (auxError && auxDirty);
        constexpr int delays[] = {1000,2000,5000,10000};
        const int baseTimeout = retry ? delays[failures] : -1;
        failures = retry ? std::min(3,failures+1) : 0;
        auto scheduleAuxDebounce = [&]() {
            const int64_t now = monotonicMs();
            if (!auxMaxWaitAt) auxMaxWaitAt = now + kAuxMaxDebounceMs;
            auxDebounceAt = std::min(now + kAuxDebounceMs, auxMaxWaitAt);
            auxDirty = true;
        };
        bool rescan = false;
        while (!rescan) {
            int timeout = baseTimeout;
            if (auxDebounceAt) {
                const int64_t rem = std::max<int64_t>(0, auxDebounceAt - monotonicMs());
                if (timeout < 0 || rem < timeout) timeout = int(rem);
            }
            pollfd fds[] = {{ifd,POLLIN,0},{sigfd,POLLIN,0},{mountFd,POLLPRI|POLLERR,0}};
            const nfds_t nfds = mountFd >= 0 ? 3 : 2;
            int n = poll(fds,nfds,timeout);
            if (n<0 && errno==EINTR) continue;
            if (n<0 || ((fds[0].revents|fds[1].revents)&(POLLERR|POLLHUP|POLLNVAL))) goto stop;
            if (n==0) {
                auxDebounceAt = 0;
                auxMaxWaitAt = 0;
                break;
            }
            if (fds[1].revents&POLLIN) {
                signalfd_siginfo sig{};
                while (read(sigfd,&sig,sizeof(sig))==ssize_t(sizeof(sig))) {
                    if (sig.ssi_signo!=SIGHUP) goto stop;
                    auxDebounceAt = 0;
                    auxMaxWaitAt = 0;
                    force=rescan=true;
                }
            }
            if (nfds == 3 && (fds[2].revents & (POLLPRI | POLLERR))) {
                uint64_t curHash = lastMountHash;
                if (readMountinfoHash(mountFd, curHash) && curHash != lastMountHash) {
                    lastMountHash = curHash;
                    scheduleAuxDebounce();
                }
            }
            if (!(fds[0].revents&POLLIN)) continue;
            alignas(inotify_event) char buf[4096];
            const ssize_t len = read(ifd,buf,sizeof(buf));
            if (len < 0 && (errno==EAGAIN || errno==EINTR)) continue;
            if (len <= 0) goto stop;
            for (ssize_t off=0;off<len;) {
                const auto* e = reinterpret_cast<const inotify_event*>(buf+off);
                off += sizeof(*e)+e->len;
                const std::string_view name = e->len ? e->name : "";
                if (e->mask & IN_Q_OVERFLOW) {
                    auxDebounceAt = 0;
                    auxMaxWaitAt = 0;
                    request=force=auxDirty=rescan=true;
                    if (wd>=0) inotify_rm_watch(ifd,wd);
                    wd=-1;
                } else if (e->wd == control) {
                    if (e->mask & IN_IGNORED) goto stop;
                    if (name=="request") {
                        auxDebounceAt = 0;
                        auxMaxWaitAt = 0;
                        request=rescan=true;
                    }
                } else if (e->wd==wdData.wd) {
                    if (e->mask & IN_IGNORED) {
                        wdData={};
                        scheduleAuxDebounce();
                    } else if (name=="user" || name=="user_de" || name=="data" || name=="app" || name=="system") {
                        refreshAllAuxWatches();
                        scheduleAuxDebounce();
                    } else if (name.empty() && (e->mask & IN_ATTRIB)) {
                        refreshAllAuxWatches();
                        scheduleAuxDebounce();
                    }
                } else if (e->wd==wdSys.wd) {
                    if (e->mask & (IN_IGNORED|IN_DELETE_SELF|IN_MOVE_SELF)) {
                        if (!(e->mask & IN_IGNORED)) inotify_rm_watch(ifd, wdSys.wd);
                        wdSys={};
                        refreshAllAuxWatches();
                        scheduleAuxDebounce();
                    } else if (name=="packages.list" || (name.empty() && (e->mask & IN_ATTRIB))) {
                        scheduleAuxDebounce();
                    }
                } else if (e->wd==wdApp.wd) {
                    if (e->mask & (IN_IGNORED|IN_DELETE_SELF|IN_MOVE_SELF)) {
                        if (!(e->mask & IN_IGNORED)) inotify_rm_watch(ifd, wdApp.wd);
                        wdApp={};
                        refreshAllAuxWatches();
                        scheduleAuxDebounce();
                    } else {
                        scheduleAuxDebounce();
                    }
                } else if (e->wd==wdUser.wd || e->wd==wdUserDe.wd || e->wd==wdProf.wd) {
                    if (e->mask & (IN_IGNORED|IN_DELETE_SELF|IN_MOVE_SELF)) {
                        if (!(e->mask & IN_IGNORED)) inotify_rm_watch(ifd, e->wd);
                        if (e->wd==wdUser.wd) wdUser={};
                        if (e->wd==wdUserDe.wd) wdUserDe={};
                        if (e->wd==wdProf.wd) wdProf={};
                        refreshAllAuxWatches();
                        scheduleAuxDebounce();
                    } else if ((name.empty() && (e->mask & IN_ATTRIB)) || isAllDigits(name)) {
                        refreshAllAuxWatches();
                        scheduleAuxDebounce();
                    }
                } else if (auto sit = dataWdToPath.find(e->wd); sit != dataWdToPath.end()) {
                    if (e->mask & (IN_IGNORED | IN_DELETE_SELF | IN_MOVE_SELF)) {
                        if (!(e->mask & IN_IGNORED)) inotify_rm_watch(ifd, e->wd);
                        dataPathToWd.erase(sit->second);
                        dataWdToPath.erase(sit);
                        refreshDataSubWatches();
                    }
                    scheduleAuxDebounce();
                } else if (e->wd==misc) {
                    if (e->mask & IN_IGNORED) { misc=-1; rescan=true; }
                    else if (e->len && isConfigDirName(e->name)) rescan=true;
                } else if (e->wd==wd) {
                    if (e->mask & (IN_MOVE_SELF|IN_DELETE_SELF|IN_IGNORED)) {
                        if (!(e->mask & IN_IGNORED)) inotify_rm_watch(ifd,wd);
                        wd=-1;
                        key.clear();
                        rescan=true;
                    } else if (name=="active" || name=="kernel_offload" ||
                               (name=="daemon.lock" && !(e->mask & IN_CLOSE_WRITE) && !lease.current(scope))) rescan=true;
                }
            }
        }
    }
stop:
    updateModulePropDescription(config,"同步器已停止");
    if (lease.current(scope)) {
        if ((nl.connected() || nl.connect()) && cleared(nl) && lease.current(scope)) {
            if (!atomicWriteFile(scope+"/kernel_ack","OFF\n")) revokeAck(scope,lease);
        } else revokeAck(scope,lease);
    }
    unlink(pidFile);
    if (mountFd >= 0) close(mountFd);
    close(ifd);
    close(sigfd);
    return 0;
}
bool parseUid(std::string_view s, uint32_t& uid) {
    if (s.empty() || (s.size()>1 && s.front()=='0')) return false;
    uint32_t value=0;
    for (char c:s) {
        if (c<'0' || c>'9' || value>(0x7fffffffu-unsigned(c-'0'))/10u) return false;
        value=value*10u+unsigned(c-'0');
    }
    uid=value;
    return true;
}
} // namespace

int main(int argc, char** argv) {
    uint8_t fallback=HMA_ISOLATED_UNION;
    if (const char* env=getenv("HMA_ISOLATED_UNION"))
        if (!strcmp(env,"0")) fallback=HMA_ISOLATED_OFF;
    std::string config, mode="--once";
    bool selected=false;
    for (int i=1;i<argc;++i) {
        std::string arg=argv[i];
        if (arg=="--config" && i+1<argc) config=argv[++i];
        else if (arg=="--isolated-union") fallback=HMA_ISOLATED_UNION;
        else if (arg=="--no-isolated-union") fallback=HMA_ISOLATED_OFF;
        else if (arg=="--daemon" || arg=="--once" || arg=="status" || arg=="clear" || arg=="refresh" || arg=="query") {
            if (selected) { fputs("只允许一个操作\n",stderr); return 2; }
            selected=true;
            mode=arg;
            if (arg=="query") {
                uint32_t caller=0, targetUid=0;
                if (argc-i<2 || argc-i>3 || !parseUid(argv[i+1],caller)) {
                    fputs("Usage: hma_prio_sync query <caller_uid> [target_uid_or_pkg]\n",stderr);
                    return 2;
                }
                bool hasTargetUid=false;
                std::string pkgName;
                if (argc-i==3) {
                    const std::string_view target(argv[i+2]);
                    if (target.empty()) return 2;
                    if (target.front()>='0' && target.front()<='9') {
                        if (!parseUid(target,targetUid)) return 2;
                        hasTargetUid=true;
                    } else {
                        if (target.size()>=HMA_PKG_NAME_MAX || target.front()=='.' || target.back()=='.' ||
                            target.find("..")!=target.npos ||
                            target.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.")!=target.npos)
                            return 2;
                        pkgName=target;
                    }
                }
                GenlClient client;
                QueryReply qr{};
                if (!client.connect() || !client.queryRule(uint32_t(caller), hasTargetUid, targetUid, pkgName, qr)) {
                    fprintf(stderr,"query failed\n");
                    return 1;
                }
                if (!hasTargetUid && pkgName.empty()) {
                    printf("caller=%u resolved=%u hidden_count=%u scope=%s\n",caller,qr.resolvedUid,
                           qr.hiddenCount,qr.result==HMA_QUERY_UNSCOPED ? "unscoped" : "scoped");
                    return 0;
                }
                const char* resStr = qr.result == HMA_QUERY_HIDDEN ? "hidden" :
                                     qr.result == HMA_QUERY_VISIBLE ? "visible" :
                                     qr.result == HMA_QUERY_PKG_NOT_FOUND ? "pkg_not_found" : "unscoped";
                printf("caller=%u resolved=%u hidden_count=%u app_id=%u result=%s\n",
                       unsigned(caller), qr.resolvedUid, qr.hiddenCount, qr.appId, resStr);
                return qr.result == HMA_QUERY_PKG_NOT_FOUND ? 1 : 0;
            }
        }
        else { fprintf(stderr,"Unknown argument: %s\n",argv[i]); return 2; }
    }
    if (mode=="status") {
        GenlClient client;
        return client.connect() && client.printStatus() ? 0 : 1;
    }
    if (!prepareRuntime()) { fprintf(stderr,"无法访问私有运行目录\n"); return 1; }
    if (mode=="refresh") return refresh();
    if (mode=="--daemon") return runDaemon(fallback,config);
    Exclusive writer;
    if (!writer.acquire("writer")) {
        fprintf(stderr,"同步器仍在运行，拒绝并发写入。需要刷新请用 refresh。\n");
        return 3;
    }
    DaemonLease lease;
    GenlClient nl;
    std::string key;
    const auto root=findActiveHmaDir();
    const auto scope=root.empty()?std::string():root+"/uid_scope";
    if (mode=="clear") {
        struct stat st{};
        bool haveScope=!scope.empty() && lstat(scope.c_str(),&st)==0;
        if (!scope.empty() && !haveScope && errno!=ENOENT) return 1;
        if (haveScope && (!S_ISDIR(st.st_mode) || !lease.ensure(scope))) return 3;
        if (!nl.connect() || !cleared(nl)) return 1;
        unlink(appDirsFile.c_str());
        if (haveScope && (!lease.current(scope) || !atomicWriteFile(scope+"/kernel_ack","OFF\n"))) return 1;
        return 0;
    }
    uint8_t value=fallback;
    const bool valid = configuredMode(config,fallback,value);
    // Invalid optional configuration must not block a separately requested OFF.
    const bool shutdown = !valid && explicitShutdown(scope);
    bool jointPkgSynced = false;
    const auto result = (valid || shutdown)
        ? syncOnce(nl,scope,lease,key,value,true,!valid,&jointPkgSynced) : Result::Config;
    const char* notice=nullptr;
    if (result == Result::Empty || result == Result::Off) unlink(appDirsFile.c_str());
    const char* auxError = result == Result::Applied ? syncAuxKernelTables(nl,notice,false,jointPkgSynced) : nullptr;
    printf("%s\n",describe(result));
    if (auxError) fprintf(stderr, "hma_prio_sync: %s\n", auxError);
    if (notice) fprintf(stderr,"hma_prio_sync: %s\n",notice);
    return success(result) && !auxError && !notice ? 0 : 1;
}
