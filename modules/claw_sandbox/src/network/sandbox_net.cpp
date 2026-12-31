/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "sandbox_manager.h"
#include "sandbox_error.h"
#include "sandbox_log.h"
#include "network/sandbox_net.h"
#include "network/sandbox_netlink.h"
#include "network/sandbox_xt.h"
#include "sandbox_utils.h"

#include <cerrno>
#include <chrono>
#include <cstring>
#include <iostream>
#include <map>
#include <thread>
#include <vector>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <linux/fib_rules.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {
constexpr const char *NETNS_PATH = "/proc/self/ns/net";
// The lock base lives in init's namespace (reached via /proc/1/root), not in
// the launcher's private view of SANDBOX_BASE_DIR: see OpenNetworkLockBaseDir.
constexpr const char *NETWORK_LOCK_DIR_NAME = "lock";
constexpr const char *NETWORK_LOCK_FILE_NAME = "sandbox_network.lock";
// The lock base relative to init's root: SANDBOX_BASE_DIR without its leading
// '/', which mkdirat/openat resolve beneath the init-root directory fd.
constexpr const char *NETWORK_LOCK_BASE_REL = SANDBOX_BASE_DIR + 1;
// One byte per pool /30 subnet: byte offset = subnet index, OFD write lock =
// the subnet's lease. Sparse and never resized, like the agent liveness file.
constexpr const char *NETWORK_POOL_LOCK_FILE_NAME = "sandbox_net_pool.lock";
// Sticky bit on both shared directories: every agent may create its lock
// files in them, but none may unlink or rename another's - a replaced lock
// file would split the byte-lock ledger the whole design rests on.
constexpr mode_t NETWORK_LOCK_DIR_MODE = 01770;
constexpr mode_t NETWORK_LOCK_FILE_MODE = 0660;
constexpr int NETWORK_LOCK_TIMEOUT_MS = 5000;
constexpr int NETWORK_LOCK_RETRY_US = 10 * 1000;
constexpr int VETH_CREATE_RETRY_TIMEOUT_MS = 5000;
constexpr int VETH_CREATE_RETRY_US = 20 * 1000;
constexpr int HOST_ROUTE_ADD_RETRY_TIMEOUT_MS = 5000;
constexpr int HOST_ROUTE_ADD_RETRY_US = 20 * 1000;
// The proxy URL goes out under the conventional spellings: http:// for the
// HTTP keys, socks5h:// for the FTP ones, bare host:port for rsync.
constexpr const char *PROXY_HTTP_ENV_KEYS[] = {
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "all_proxy",
    "GRPC_PROXY", "grpc_proxy"
};
constexpr const char *PROXY_SOCKS5_ENV_KEYS[] = {
    "FTP_PROXY", "ftp_proxy",
};
constexpr const char *PROXY_HOSTPORT_ENV_KEYS[] = {
    "RSYNC_PROXY", "rsync_proxy"
};
constexpr const char *PROXY_HTTP_URL_PREFIX = "http://";
constexpr const char *PROXY_SOCKS5_URL_PREFIX = "socks5h://";
constexpr const char *PROXY_NO_PROXY_KEYS[] = {
    "NO_PROXY", "no_proxy"
};
constexpr const char *PROXY_NO_PROXY_VALUE = "localhost,127.0.0.1,::1";

// Link names: "h"/"s" + <uid, 7 base32 chars> + <mark, 6 base32 chars>.
constexpr char VETH_HOST_PREFIX[] = "h";
constexpr char VETH_TASK_PREFIX[] = "s";
// Lowercase base32: every character is safe in a link name.
constexpr char BASE32_ALPHABET[] = "abcdefghijklmnopqrstuvwxyz234567";
constexpr size_t BASE32_BITS_PER_CHAR = 5;
constexpr uint64_t BASE32_CHAR_MASK = (1ULL << BASE32_BITS_PER_CHAR) - 1;
// 32-bit uid left-aligned into 7 x 5-bit groups.
constexpr size_t VETH_UID_SEG_LEN = 7;
// sbxMark's high 30 bits as 6 x 5-bit groups.
constexpr size_t VETH_MARK_SEG_LEN = 6;
static_assert(sizeof(VETH_HOST_PREFIX) - 1 + VETH_UID_SEG_LEN + VETH_MARK_SEG_LEN <= IFNAMSIZ - 1,
    "generated veth names must fit the kernel's IFNAMSIZ link-name limit");
constexpr size_t VETH_UID_PAD_BITS = VETH_UID_SEG_LEN * BASE32_BITS_PER_CHAR -
    SANDBOX_IPV4_ADDR_BITS;
// The sandbox-side task end's prefix: the /30 whose ".2" is the sbxMark.
constexpr uint8_t TASK_PREFIX_LEN = SANDBOX_IPV4_ADDR_BITS - SANDBOX_SLASH30_HOST_BITS;
static_assert(TASK_PREFIX_LEN == 30, "the sandbox task interface is a /30");
// lo is ifindex 1 in every netns.
constexpr uint32_t LOOPBACK_IFINDEX = 1;
constexpr size_t VETH_NAME_LEN = 1 + VETH_UID_SEG_LEN + VETH_MARK_SEG_LEN;
constexpr uint8_t HOST_ROUTE_PREFIX_LEN = 32;
constexpr uint32_t NETWORK_SANDBOX_ROUTE_TABLE_ID = 200;
constexpr uint32_t NETWORK_PROXY_RETURN_RULE_PRIORITY = 89;
// The fallback candidates of the design's allocation table (§10.1): each
// pair is one route table and the return-rule priority used with it.
constexpr uint32_t NETWORK_SANDBOX_ROUTE_TABLE_ID_ALT1 = 201;
constexpr uint32_t NETWORK_SANDBOX_ROUTE_TABLE_ID_ALT2 = 202;
constexpr uint32_t NETWORK_SANDBOX_ROUTE_TABLE_ID_ALT3 = 203;
constexpr uint32_t NETWORK_PROXY_RETURN_RULE_PRIORITY_ALT1 = 91;
constexpr uint32_t NETWORK_PROXY_RETURN_RULE_PRIORITY_ALT2 = 93;
constexpr uint32_t NETWORK_PROXY_RETURN_RULE_PRIORITY_ALT3 = 95;
static std::string ToBase32(uint64_t value, size_t chars)
{
    std::string out;
    out.reserve(chars);
    for (size_t i = chars; i > 0; i--) {
        out.push_back(BASE32_ALPHABET[(value >> ((i - 1) * BASE32_BITS_PER_CHAR)) &
            BASE32_CHAR_MASK]);
    }
    return out;
}

static std::string MakeUidSegment(uint32_t uid)
{
    return ToBase32(static_cast<uint64_t>(uid) << VETH_UID_PAD_BITS, VETH_UID_SEG_LEN);
}

// The mark's high 30 bits; "" when not an IPv4 address.
static std::string MakeMarkSegment(const std::string &sbxMark)
{
    struct in_addr mark = {};
    if (inet_pton(AF_INET, sbxMark.c_str(), &mark) != 1) {
        return std::string();
    }
    return ToBase32(ntohl(mark.s_addr) >> SANDBOX_SLASH30_HOST_BITS, VETH_MARK_SEG_LEN);
}

static std::string MakePeerVethName(const std::string &vethHost)
{
    const size_t prefixLen = strlen(VETH_HOST_PREFIX);
    if (vethHost.compare(0, prefixLen, VETH_HOST_PREFIX) == 0) {
        return std::string(VETH_TASK_PREFIX) + vethHost.substr(prefixLen);
    }
    return vethHost;
}

static int MakeTaskGatewayIP(const std::string &sbxMark, std::string &out)
{
    struct in_addr mark = {};
    if (inet_pton(AF_INET, sbxMark.c_str(), &mark) != 1) {
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    const uint32_t host = ntohl(mark.s_addr);
    struct in_addr gateway = {};
    gateway.s_addr = htonl((host & ~SANDBOX_SLASH30_HOST_MASK) |
        SANDBOX_SLASH30_GATEWAY_HOST);
    char buf[INET_ADDRSTRLEN] = {0};
    if (inet_ntop(AF_INET, &gateway, buf, sizeof(buf)) == nullptr) {
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    out = buf;
    return SANDBOX_SUCCESS;
}

// The per-app prefix for all the app's veth names and drainage chains;
// uid-derived, so cleanup needs neither a mark nor a lease.
static std::string MakeDrainagePrefix(uint32_t uid)
{
    return std::string(VETH_HOST_PREFIX) + MakeUidSegment(uid);
}

/*
 * The /30 leases: byte offset = subnet index, OFD write lock = the lease,
 * so the fd's close - orderly or by the holder's death - is the whole
 * allocation record. The pre-fork parent holds it for the sandbox's
 * runtime. Agent-issued and auto-allocation subnets share the file but
 * never overlap. The sticky bit only stops non-owners: a replaced file
 * splits the ledger, so the design rests on the launchers' shared trust
 * domain.
 */
static int OpenSubnetPoolLockFile(int lockDirFd)
{
    const int fd = openat(lockDirFd, NETWORK_POOL_LOCK_FILE_NAME,
        O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, NETWORK_LOCK_FILE_MODE);
    if (fd < 0) {
        SANDBOX_LOGE("open subnet pool lock file failed: %{public}s", strerror(errno));
        return -1;
    }
    (void)fchmod(fd, NETWORK_LOCK_FILE_MODE);
    if (geteuid() == ROOT_UID) {
        struct stat dirStat = {};
        struct stat fileStat = {};
        if (fstat(lockDirFd, &dirStat) == 0 && fstat(fd, &fileStat) == 0 &&
            (fileStat.st_uid != dirStat.st_uid || fileStat.st_gid != dirStat.st_gid)) {
            (void)fchown(fd, dirStat.st_uid, dirStat.st_gid);
        }
    }
    return fd;
}

static bool SetSubnetLeaseLock(int fd, uint32_t subnetIdx, short type)
{
    if (fd < 0) {
        errno = EBADF;
        return false;
    }
    struct flock lock = {};
    lock.l_type = type;
    lock.l_whence = SEEK_SET;
    lock.l_start = static_cast<off_t>(subnetIdx);
    lock.l_len = 1;
    return fcntl(fd, F_OFD_SETLK, &lock) == 0;
}

/*
 * The port lease, region 2 of the pool file: a shared read lock per live
 * sandbox, so the byte's writer is always the last user reclaiming the
 * port's return rules. Keyed by port because the rules are.
 */
static bool SetPortLeaseLock(int fd, uint16_t port, short type)
{
    if (fd < 0) {
        errno = EBADF;
        return false;
    }
    struct flock lock = {};
    lock.l_type = type;
    lock.l_whence = SEEK_SET;
    lock.l_start = static_cast<off_t>(SandboxPortLockOffset(port));
    lock.l_len = 1;
    return fcntl(fd, F_OFD_SETLK, &lock) == 0;
}

// A spreading start so concurrent sandboxes probe different indices; the
// seed only needs to spread, not to be unpredictable.
constexpr uint32_t SUBNET_PROBE_SEED_SHIFT_A = 13;
constexpr uint32_t SUBNET_PROBE_SEED_SHIFT_B = 17;
constexpr uint32_t SUBNET_PROBE_SEED_SHIFT_C = 5;

static uint32_t RandomAutoSubnetStart()
{
    struct timespec now = {};
    (void)clock_gettime(CLOCK_MONOTONIC, &now);
    uint32_t seed = static_cast<uint32_t>(getpid()) ^ static_cast<uint32_t>(now.tv_nsec);
    seed ^= seed << SUBNET_PROBE_SEED_SHIFT_A;
    seed ^= seed >> SUBNET_PROBE_SEED_SHIFT_B;
    seed ^= seed << SUBNET_PROBE_SEED_SHIFT_C;
    return seed % SANDBOX_AUTO_POOL_SUBNETS;
}

/*
 * A refused write lock (EAGAIN/EACCES) means the byte is leased; any other
 * lock failure says nothing about the pool and must not be read as
 * "leased" - scanning on would misreport a lock error as pool exhaustion.
 */
static int AcquireSubnetLease(int poolFd, bool agentIssued, uint32_t agentIdx,
    uint32_t &leasedIdx)
{
    if (agentIssued) {
        if (SetSubnetLeaseLock(poolFd, agentIdx, F_WRLCK)) {
            leasedIdx = agentIdx;
            return SANDBOX_SUCCESS;
        }
        if (errno != EAGAIN && errno != EACCES) {
            SANDBOX_LOGE("subnet lease lock failed: %{public}s", strerror(errno));
            return SANDBOX_ERR_NETWORK_LOCK_FAILED;
        }
        return SANDBOX_ERR_NETWORK_MARK_CONFLICT;
    }
    const uint32_t start = RandomAutoSubnetStart();
    for (uint32_t step = 0; step < SANDBOX_AUTO_POOL_SUBNETS; step++) {
        const uint32_t idx = SANDBOX_AGENT_POOL_SUBNETS +
            (start + step) % SANDBOX_AUTO_POOL_SUBNETS;
        if (SetSubnetLeaseLock(poolFd, idx, F_WRLCK)) {
            leasedIdx = idx;
            return SANDBOX_SUCCESS;
        }
        if (errno != EAGAIN && errno != EACCES) {
            SANDBOX_LOGE("subnet lease lock failed: %{public}s", strerror(errno));
            return SANDBOX_ERR_NETWORK_LOCK_FAILED;
        }
    }
    return SANDBOX_ERR_NETWORK_POOL_EXHAUSTED;
}

// The parser already insists on this; re-checked here, and the port must
// be unprivileged: the proxy runs without capabilities.
static int ValidateProxyEndpoint(const SandboxPolicyNetworkConfig &networkRules,
    uint16_t &proxyPort)
{
    std::string ip;
    if (!SplitIpPort(networkRules.proxyEndpoint, ip, proxyPort) || ip != NETWORK_PROXY_LOOPBACK_IP) {
        std::cerr << "Error: Network policy proxy endpoint must be \"" <<
                      NETWORK_PROXY_LOOPBACK_IP << ":<port>\": " <<
                      networkRules.proxyEndpoint << std::endl;
        SANDBOX_LOGE("Network policy proxy endpoint must be %{public}s:<port>: %{public}s",
            NETWORK_PROXY_LOOPBACK_IP, networkRules.proxyEndpoint.c_str());
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    if (proxyPort < MIN_UNPRIVILEGED_PORT) {
        SANDBOX_LOGE("Network policy proxy port must be >= %{public}u: %{public}u",
            static_cast<unsigned>(MIN_UNPRIVILEGED_PORT), static_cast<unsigned>(proxyPort));
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    return SANDBOX_SUCCESS;
}

// Defense in depth: a bypassed parser must not lease an auto-range subnet.
static int ValidateAgentMark(const SandboxPolicyNetworkConfig &networkRules, uint32_t &agentIdx)
{
    struct in_addr mark = {};
    if (inet_pton(AF_INET, networkRules.sbxMark.c_str(), &mark) != 1) {
        std::cerr << "Error: Network policy sbx mark is not an IPv4 address: " <<
                      networkRules.sbxMark << std::endl;
        SANDBOX_LOGE("Network policy sbx mark is not an IPv4 address: %{public}s",
            networkRules.sbxMark.c_str());
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    const uint32_t markHost = ntohl(mark.s_addr);
    if (!IsAgentIssuableMark(markHost)) {
        std::cerr << "Error: Network policy sbx mark is outside the agent-issued range: " <<
                      networkRules.sbxMark << std::endl;
        SANDBOX_LOGE("Network policy sbx mark is outside the agent-issued range: %{public}s",
            networkRules.sbxMark.c_str());
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    agentIdx = SandboxSubnetIndex(markHost);
    return SANDBOX_SUCCESS;
}

// The ".2" host address of the leased /30, dotted-quad form.
static int FormatAutoMark(uint32_t leasedIdx, std::string &mark)
{
    const uint32_t markHost = SANDBOX_NETWORK_V4 |
        (leasedIdx << SANDBOX_SLASH30_HOST_BITS) | SANDBOX_SLASH30_USABLE_HOST;
    struct in_addr addr = {};
    addr.s_addr = htonl(markHost);
    char buf[INET_ADDRSTRLEN] = {0};
    if (inet_ntop(AF_INET, &addr, buf, sizeof(buf)) == nullptr) {
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    mark = buf;
    return SANDBOX_SUCCESS;
}

// Any-path close: the dying process's last fd releases the byte lock, no
// reaper needed.
static void ReleaseSubnetLease(NetworkResources &resources)
{
    if (resources.subnetLeaseFd < 0) {
        return;
    }
    SANDBOX_FDSAN_CLOSE(resources.subnetLeaseFd, SANDBOX_FDSAN_SITE_NET_POOL_LOCK);
    resources.subnetLeaseFd = -1;
}

// Agent-issued marks lock their fixed index, auto-allocation probes its own
// range; every failure path closes the fd here.
static int LeaseSandboxSubnet(const SandboxPolicyNetworkConfig &networkRules,
    bool agentIssued, uint32_t agentIdx, int poolLockDirFd, NetworkResources &resources)
{
    if (poolLockDirFd < 0) {
        SANDBOX_LOGE("network lock directory fd is invalid");
        return SANDBOX_ERR_NETWORK_LOCK_FAILED;
    }
    const int poolFd = OpenSubnetPoolLockFile(poolLockDirFd);
    if (poolFd < 0) {
        return SANDBOX_ERR_NETWORK_LOCK_FAILED;
    }
    SANDBOX_FDSAN_MARK(poolFd, SANDBOX_FDSAN_SITE_NET_POOL_LOCK);
    uint32_t leasedIdx = 0;
    const int leaseRet = AcquireSubnetLease(poolFd, agentIssued, agentIdx, leasedIdx);
    if (leaseRet != SANDBOX_SUCCESS) {
        if (leaseRet == SANDBOX_ERR_NETWORK_MARK_CONFLICT) {
            SANDBOX_LOGE("Network policy sbx mark is leased by another sandbox: %{public}s",
                networkRules.sbxMark.c_str());
        } else if (leaseRet == SANDBOX_ERR_NETWORK_POOL_EXHAUSTED) {
            SANDBOX_LOGE("Network autopool has no free /30 subnet left");
        }
        SANDBOX_FDSAN_CLOSE(poolFd, SANDBOX_FDSAN_SITE_NET_POOL_LOCK);
        return leaseRet;
    }
    int ret = SANDBOX_SUCCESS;
    if (agentIssued) {
        resources.sbxMark = networkRules.sbxMark;
    } else {
        ret = FormatAutoMark(leasedIdx, resources.sbxMark);
    }
    if (ret != SANDBOX_SUCCESS) {
        SANDBOX_FDSAN_CLOSE(poolFd, SANDBOX_FDSAN_SITE_NET_POOL_LOCK);
        return ret;
    }
    resources.subnetLeaseFd = poolFd;
    return SANDBOX_SUCCESS;
}

// All names derive from uid + leased mark, so a rerun derives the same names.
static int FillVethNames(uint32_t uid, NetworkResources &resources)
{
    if (MakeTaskGatewayIP(resources.sbxMark, resources.taskGatewayIP) != SANDBOX_SUCCESS) {
        std::cerr << "Error: Network policy sbx mark has no gateway address: " <<
                      resources.sbxMark << std::endl;
        SANDBOX_LOGE("Network policy sbx mark has no gateway address: %{public}s",
            resources.sbxMark.c_str());
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    resources.taskPrefixLen = TASK_PREFIX_LEN;
    const std::string markSeg = MakeMarkSegment(resources.sbxMark);
    if (markSeg.empty()) {
        SANDBOX_LOGE("Network policy sbx mark is not a usable IPv4 address: %{public}s",
            resources.sbxMark.c_str());
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    resources.vethHost = std::string(VETH_HOST_PREFIX) + MakeUidSegment(uid) + markSeg;
    resources.vethTask = MakePeerVethName(resources.vethHost);
    resources.drainagePrefix = MakeDrainagePrefix(uid);
    return SANDBOX_SUCCESS;
}

// The mark comes from the policy (agent range) or auto-allocation; the lease
// fd is held by the pre-fork parent for the sandbox's lifetime.
static int FillNetworkResources(const SandboxPolicyNetworkConfig &networkRules,
    uint32_t uid, int poolLockDirFd, NetworkResources &resources)
{
    int ret = ValidateProxyEndpoint(networkRules, resources.proxyPort);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    const bool agentIssued = !networkRules.sbxMark.empty();
    uint32_t agentIdx = 0;
    if (agentIssued) {
        ret = ValidateAgentMark(networkRules, agentIdx);
        if (ret != SANDBOX_SUCCESS) {
            return ret;
        }
    }
    ret = LeaseSandboxSubnet(networkRules, agentIssued, agentIdx, poolLockDirFd, resources);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    ret = FillVethNames(uid, resources);
    if (ret != SANDBOX_SUCCESS) {
        ReleaseSubnetLease(resources);
    }
    return ret;
}

/*
 * The shared route table and return-rule priority are not leased: the
 * installed return rules are the record. The first sandbox admits a free
 * candidate under the network lock; later ones read the table/priority
 * back from the rules. A return rule matches only locally generated proxy
 * replies: ipproto tcp/udp + iif lo + from 127.0.0.1 + sport <proxyPort>
 * + to 10.150.0.0/16 -> sandbox route table.
 */
struct GlobalSandboxNetworkResources {
    uint32_t sandboxRouteTable = 0;
    uint32_t returnRulePriority = 0;
};

constexpr GlobalSandboxNetworkResources GLOBAL_SANDBOX_NETWORK_CANDIDATES[] = {
    {NETWORK_SANDBOX_ROUTE_TABLE_ID, NETWORK_PROXY_RETURN_RULE_PRIORITY},
    {NETWORK_SANDBOX_ROUTE_TABLE_ID_ALT1, NETWORK_PROXY_RETURN_RULE_PRIORITY_ALT1},
    {NETWORK_SANDBOX_ROUTE_TABLE_ID_ALT2, NETWORK_PROXY_RETURN_RULE_PRIORITY_ALT2},
    {NETWORK_SANDBOX_ROUTE_TABLE_ID_ALT3, NETWORK_PROXY_RETURN_RULE_PRIORITY_ALT3},
};

class NetworkResourceLock {
public:
    explicit NetworkResourceLock(int lockDirFd) : lockDirFd_(lockDirFd) {}
    ~NetworkResourceLock()
    {
        Release();
    }
    NetworkResourceLock(const NetworkResourceLock &) = delete;
    NetworkResourceLock &operator=(const NetworkResourceLock &) = delete;

    // Ends the exclusive section early: the global lock covers only picking
    // the table/priority and the port's rules; table transactions take
    // their own byte.
    void Release()
    {
        if (fd_ < 0) {
            return;
        }
        (void)flock(fd_, LOCK_UN);
        SANDBOX_FDSAN_CLOSE(fd_, SANDBOX_FDSAN_SITE_NET_LOCK_FILE);
        fd_ = -1;
    }

    bool Acquire()
    {
        if (lockDirFd_ < 0) {
            SANDBOX_LOGE("network lock directory fd is invalid");
            return false;
        }
        fd_ = openat(lockDirFd_, NETWORK_LOCK_FILE_NAME,
            O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, NETWORK_LOCK_FILE_MODE);
        if (fd_ < 0) {
            SANDBOX_LOGE("open network lock failed: %{public}s", strerror(errno));
            return false;
        }
        SANDBOX_FDSAN_MARK(fd_, SANDBOX_FDSAN_SITE_NET_LOCK_FILE);
        (void)fchmod(fd_, NETWORK_LOCK_FILE_MODE);

        const auto deadline = std::chrono::steady_clock::now() +
            std::chrono::milliseconds(NETWORK_LOCK_TIMEOUT_MS);
        while (std::chrono::steady_clock::now() <= deadline) {
            if (flock(fd_, LOCK_EX | LOCK_NB) == 0) {
                return true;
            }
            const int saved = errno;
            if (saved != EWOULDBLOCK && saved != EAGAIN) {
                SANDBOX_LOGE("network lock failed: %{public}s", strerror(saved));
                Release();
                return false;
            }
            std::this_thread::sleep_for(std::chrono::microseconds(NETWORK_LOCK_RETRY_US));
        }
        SANDBOX_LOGE("network lock timed out after %{public}d ms", NETWORK_LOCK_TIMEOUT_MS);
        Release();
        return false;
    }

private:
    int lockDirFd_ = -1;
    int fd_ = -1;
};

static NlRuleV4 MakeReturnRuleV4(const GlobalSandboxNetworkResources &resources,
    uint8_t protocol, uint16_t proxyPort)
{
    NlRuleV4 rule;
    rule.family = AF_INET;
    rule.srcLen = SANDBOX_IPV4_ADDR_BITS;
    rule.src = SANDBOX_LOOPBACK_V4;
    rule.dstLen = SANDBOX_NETWORK_PREFIX_LEN;
    rule.dst = SANDBOX_NETWORK_V4;
    rule.priority = resources.returnRulePriority;
    rule.table = resources.sandboxRouteTable;
    rule.action = FR_ACT_TO_TBL;
    rule.iif = "lo";
    rule.protocol = protocol;
    rule.sport = proxyPort;
    rule.sportEnd = proxyPort;
    return rule;
}

static bool RuleMatches(const NlRuleV4 &rule, const NlRuleV4 &expected)
{
    return rule.family == expected.family && rule.dstLen == expected.dstLen &&
        rule.srcLen == expected.srcLen && rule.action == expected.action &&
        rule.priority == expected.priority && rule.table == expected.table &&
        rule.dst == expected.dst && rule.src == expected.src && rule.iif == expected.iif &&
        rule.protocol == expected.protocol && rule.tos == expected.tos &&
        rule.flags == expected.flags && rule.sport == expected.sport &&
        rule.sportEnd == expected.sportEnd && rule.dport == expected.dport &&
        rule.dportEnd == expected.dportEnd;
}

static bool IsReturnRuleShape(const NlRuleV4 &rule)
{
    return rule.family == AF_INET && rule.action == FR_ACT_TO_TBL &&
        rule.srcLen == SANDBOX_IPV4_ADDR_BITS && rule.src == SANDBOX_LOOPBACK_V4 &&
        rule.dstLen == SANDBOX_NETWORK_PREFIX_LEN && rule.dst == SANDBOX_NETWORK_V4 &&
        rule.iif == "lo" && rule.priority != 0 && rule.table != 0 &&
        rule.tos == 0 && rule.flags == 0 && rule.dport == 0 && rule.dportEnd == 0 &&
        (rule.protocol == IPPROTO_TCP || rule.protocol == IPPROTO_UDP) &&
        rule.sport != 0 && rule.sportEnd == rule.sport;
}

static bool IsSandboxHostVethName(const char *name);

static bool IsSandboxRoute(const NlRouteV4 &route, uint32_t table)
{
    if (route.family != AF_INET || route.table != table ||
        route.dstLen != HOST_ROUTE_PREFIX_LEN || route.type != RTN_UNICAST ||
        route.scope != RT_SCOPE_LINK || route.oif == 0 ||
        (route.dst & SANDBOX_NETWORK_NETMASK) != SANDBOX_NETWORK_V4) {
        return false;
    }
    char ifName[IFNAMSIZ] = {};
    return if_indextoname(route.oif, ifName) != nullptr && IsSandboxHostVethName(ifName);
}

// No return rule may live under a different table/priority, and no other
// rule may occupy the candidate's priority or table.
static bool ReturnRulesConflict(const GlobalSandboxNetworkResources &candidate,
    const std::vector<NlRuleV4> &rules)
{
    for (const NlRuleV4 &rule : rules) {
        if (IsReturnRuleShape(rule)) {
            if (rule.priority != candidate.returnRulePriority ||
                rule.table != candidate.sandboxRouteTable) {
                return true;
            }
            continue;
        }
        if (rule.priority == candidate.returnRulePriority ||
            rule.table == candidate.sandboxRouteTable) {
            return true;
        }
    }
    return false;
}

// A candidate table must hold only this design's own host-veth /32 routes.
// Admission only: once in use, a foreign route affects the running
// sandboxes either way.
static bool ForeignRoutesConflict(const GlobalSandboxNetworkResources &candidate,
    const std::vector<NlRouteV4> &routes)
{
    for (const NlRouteV4 &route : routes) {
        if (route.table == candidate.sandboxRouteTable &&
            !IsSandboxRoute(route, candidate.sandboxRouteTable)) {
            return true;
        }
    }
    return false;
}

static bool RuleInList(const std::vector<NlRuleV4> &rules, const NlRuleV4 &expected)
{
    for (const NlRuleV4 &rule : rules) {
        if (RuleMatches(rule, expected)) {
            return true;
        }
    }
    return false;
}

// Return rules must all agree on one table/priority, with no foreign rule
// occupying either.
static int FindExistingReturnResources(const std::vector<NlRuleV4> &rules,
    GlobalSandboxNetworkResources &existing, bool &haveExisting)
{
    haveExisting = false;
    for (const NlRuleV4 &rule : rules) {
        if (!IsReturnRuleShape(rule)) {
            continue;
        }
        if (!haveExisting) {
            existing = {rule.table, rule.priority};
            haveExisting = true;
        } else if (existing.sandboxRouteTable != rule.table ||
            existing.returnRulePriority != rule.priority) {
            SANDBOX_LOGE("return rules use inconsistent table/priority");
            return SANDBOX_ERR_NETWORK_MARK_CONFLICT;
        }
    }
    if (haveExisting && ReturnRulesConflict(existing, rules)) {
        SANDBOX_LOGE("existing sandbox network resources conflict with foreign rules");
        return SANDBOX_ERR_NETWORK_MARK_CONFLICT;
    }
    return SANDBOX_SUCCESS;
}

// rules is the same lock window's dump, reused by the return-rule check;
// the routes dump is paid only at admission.
static int EnsureGlobalSandboxNetworkResources(GlobalSandboxNetworkResources &selected,
    std::vector<NlRuleV4> &rules)
{
    NlResult r = NlListRulesV4(rules);
    if (!r.Ok()) {
        SANDBOX_LOGE("list fib rules failed err=%{public}d detail=%{public}s",
            r.err, r.detail.c_str());
        return SANDBOX_ERR_NETWORK_ROUTE_FAILED;
    }
    bool haveExisting = false;
    GlobalSandboxNetworkResources existing;
    const int found = FindExistingReturnResources(rules, existing, haveExisting);
    if (found != SANDBOX_SUCCESS) {
        return found;
    }
    if (haveExisting) {
        selected = existing;
        return SANDBOX_SUCCESS;
    }

    // Admission: no return rule exists anywhere, so pick the first candidate
    // whose table holds no foreign routes. Only this path pays the dump.
    std::vector<NlRouteV4> routes;
    r = NlListRoutesV4(routes);
    if (!r.Ok()) {
        SANDBOX_LOGE("list routes failed err=%{public}d detail=%{public}s",
            r.err, r.detail.c_str());
        return SANDBOX_ERR_NETWORK_ROUTE_FAILED;
    }
    for (const GlobalSandboxNetworkResources &candidate : GLOBAL_SANDBOX_NETWORK_CANDIDATES) {
        if (ReturnRulesConflict(candidate, rules) ||
            ForeignRoutesConflict(candidate, routes)) {
            SANDBOX_LOGD("global sandbox candidate table=%{public}u priority=%{public}u "
                "conflicted, trying next", candidate.sandboxRouteTable,
                candidate.returnRulePriority);
            continue;
        }
        selected = candidate;
        return SANDBOX_SUCCESS;
    }
    SANDBOX_LOGE("no free sandbox route table/return priority candidate");
    return SANDBOX_ERR_NETWORK_MARK_CONFLICT;
}

static int EnsureOneReturnRule(const NlRuleV4 &expected, bool &added)
{
    added = false;
    NlResult r = NlAddRuleV4(expected);
    if (r.Ok()) {
        added = true;
        return SANDBOX_SUCCESS;
    }
    if (r.err == EEXIST) {
        std::vector<NlRuleV4> latest;
        if (NlListRulesV4(latest).Ok() && RuleInList(latest, expected)) {
            return SANDBOX_SUCCESS;
        }
        return SANDBOX_ERR_NETWORK_MARK_CONFLICT;
    }
    SANDBOX_LOGE("install return rule err=%{public}d", r.err);
    return SANDBOX_ERR_NETWORK_ROUTE_FAILED;
}

// rules is the caller's dump from the same lock window; no second listing
// is needed.
static int EnsureReturnRulesForPort(const GlobalSandboxNetworkResources &resources,
    uint16_t proxyPort, const std::vector<NlRuleV4> &rules)
{
    bool addedTcp = false;
    bool addedUdp = false;
    const NlRuleV4 tcpRule = MakeReturnRuleV4(resources, IPPROTO_TCP, proxyPort);
    const NlRuleV4 udpRule = MakeReturnRuleV4(resources, IPPROTO_UDP, proxyPort);
    int ret = SANDBOX_SUCCESS;
    if (!RuleInList(rules, tcpRule)) {
        ret = EnsureOneReturnRule(tcpRule, addedTcp);
    }
    if (ret == SANDBOX_SUCCESS && !RuleInList(rules, udpRule)) {
        ret = EnsureOneReturnRule(udpRule, addedUdp);
    }
    if (ret != SANDBOX_SUCCESS) {
        // Undo only what this call added: the caller still holds the global
        // lock, so no other sandbox can have adopted these rules yet.
        if (addedUdp) {
            (void)NlDelRuleV4(udpRule);
        }
        if (addedTcp) {
            (void)NlDelRuleV4(tcpRule);
        }
    }
    return ret;
}

// The last user of a port reclaims its return rules: keyed by port alone,
// one listing finds them; the write lock the caller holds proves no live
// sandbox still needs them.
static bool RemoveReturnRulesForPort(uint16_t port)
{
    std::vector<NlRuleV4> rules;
    const NlResult listed = NlListRulesV4(rules);
    if (!listed.Ok()) {
        SANDBOX_LOGE("list fib rules failed err=%{public}d detail=%{public}s",
            listed.err, listed.detail.c_str());
        return false;
    }
    bool ok = true;
    for (const NlRuleV4 &rule : rules) {
        if (!IsReturnRuleShape(rule) || rule.sport != port) {
            continue;
        }
        const NlResult removed = NlDelRuleV4(rule);
        if (!removed.Ok()) {
            SANDBOX_LOGE("delete return rule port=%{public}u err=%{public}d",
                static_cast<unsigned>(rule.sport), removed.err);
            ok = false;
        }
    }
    return ok;
}

/*
 * The install runs on its own lane thread (or inline when the thread cannot
 * be spawned), setns()ing into the host netns and raising its own
 * per-thread capabilities. pthread, not std::thread: the build disables
 * exceptions.
 */
struct DrainageLane {
    int hostNetnsFd = -1;
    int lockDirFd = -1;
    std::string prefix;
    uint16_t port = 0;
    int result = SANDBOX_SUCCESS;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    bool resourceReady = false;
    int resourceResult = SANDBOX_SUCCESS;
    uint32_t sandboxRouteTable = 0;
    uint32_t returnRulePriority = 0;
};

// The lane's mutex is only ever held through this guard.
namespace {
class LaneMutexGuard {
public:
    explicit LaneMutexGuard(pthread_mutex_t &mutex) : mutex_(mutex)
    {
        (void)pthread_mutex_lock(&mutex_);
    }
    ~LaneMutexGuard()
    {
        (void)pthread_mutex_unlock(&mutex_);
    }
    LaneMutexGuard(const LaneMutexGuard &) = delete;
    LaneMutexGuard &operator=(const LaneMutexGuard &) = delete;

private:
    pthread_mutex_t &mutex_;
};
} // namespace

static void PublishDrainageResources(DrainageLane *lane, int result,
    const GlobalSandboxNetworkResources &resources)
{
    LaneMutexGuard guard(lane->mutex);
    lane->resourceResult = result;
    lane->sandboxRouteTable = resources.sandboxRouteTable;
    lane->returnRulePriority = resources.returnRulePriority;
    lane->resourceReady = true;
    pthread_cond_broadcast(&lane->cond);
}

// Two short lock scopes: the global lock guards the shared table/priority
// and the port's rules; the xtables transaction takes its own per-table
// byte, so different apps do not queue behind each other's rewrites.
static int RunDrainageTransaction(DrainageLane *lane)
{
    GlobalSandboxNetworkResources resources;
    {
        NetworkResourceLock lock(lane->lockDirFd);
        if (!lock.Acquire()) {
            PublishDrainageResources(lane, SANDBOX_ERR_NETWORK_LOCK_FAILED,
                GlobalSandboxNetworkResources{});
            return SANDBOX_ERR_NETWORK_LOCK_FAILED;
        }
        std::vector<NlRuleV4> rules;
        const int ret = EnsureGlobalSandboxNetworkResources(resources, rules);
        PublishDrainageResources(lane, ret, resources);
        if (ret != SANDBOX_SUCCESS) {
            return ret;
        }
        const int rulesRet = EnsureReturnRulesForPort(resources, lane->port, rules);
        if (rulesRet != SANDBOX_SUCCESS) {
            return rulesRet;
        }
    }
    if (!XtInstallDrainage(lane->prefix, lane->port, lane->lockDirFd)) {
        // The return rules stay: shared per port, reclaimed only by the last
        // lease holder (CleanupDrainage). The table transaction runs outside
        // the global lock, so a concurrent sandbox may have adopted them.
        return SANDBOX_ERR_NETWORK_IPTABLES_FAILED;
    }
    return SANDBOX_SUCCESS;
}

static void *DrainageLaneMain(void *arg)
{
    DrainageLane *lane = static_cast<DrainageLane *>(arg);
    // The lane thread's raised window ends with this function on every path.
    NlCapGuard capGuard;
    if (!NlEnsureNetAdminCaps()) {
        SANDBOX_LOGW("SetupNetwork: drainage lane lacks CAP_NET_ADMIN, continuing");
    }
    if (setns(lane->hostNetnsFd, CLONE_NEWNET) != 0) {
        SANDBOX_LOGE("SetupNetwork: drainage lane setns failed: %{public}s", strerror(errno));
        lane->result = SANDBOX_ERR_NS_FAILED;
        PublishDrainageResources(lane, lane->result, GlobalSandboxNetworkResources{});
        return nullptr;
    }
    lane->result = RunDrainageTransaction(lane);
    if (lane->result != SANDBOX_SUCCESS) {
        SANDBOX_LOGE("SetupNetwork: drainage transaction FAILED ret=%{public}d", lane->result);
    }
    return nullptr;
}

static int WaitDrainageResources(DrainageLane *lane, uint32_t &sandboxRouteTable)
{
    LaneMutexGuard guard(lane->mutex);
    while (!lane->resourceReady) {
        pthread_cond_wait(&lane->cond, &lane->mutex);
    }
    const int result = lane->resourceResult;
    sandboxRouteTable = lane->sandboxRouteTable;
    return result;
}

static int InitDrainageLane(DrainageLane &lane, int hostNetnsFd, int lockDirFd,
    const std::string &prefix, uint16_t port)
{
    if (pthread_mutex_init(&lane.mutex, nullptr) != 0) {
        SANDBOX_LOGE("SetupNetwork: drainage lane mutex init failed");
        return SANDBOX_ERR_GENERIC;
    }
    if (pthread_cond_init(&lane.cond, nullptr) != 0) {
        SANDBOX_LOGE("SetupNetwork: drainage lane cond init failed");
        pthread_mutex_destroy(&lane.mutex);
        return SANDBOX_ERR_GENERIC;
    }
    lane.hostNetnsFd = hostNetnsFd;
    lane.lockDirFd = lockDirFd;
    lane.prefix = prefix;
    lane.port = port;
    return SANDBOX_SUCCESS;
}

static void DestroyDrainageLane(DrainageLane &lane)
{
    pthread_cond_destroy(&lane.cond);
    pthread_mutex_destroy(&lane.mutex);
}

// Runs the transaction on its own thread, or inline; both paths publish the
// resources the caller waits for. Returns whether the lane is threaded.
static bool StartDrainageLane(DrainageLane &lane, pthread_t &thread)
{
    if (pthread_create(&thread, nullptr, DrainageLaneMain, &lane) == 0) {
        return true;
    }
    SANDBOX_LOGW("SetupNetwork: drainage lane thread spawn failed, running inline");
    if (!NlEnsureNetAdminCaps()) {
        SANDBOX_LOGW("SetupNetwork: inline drainage lacks CAP_NET_ADMIN, continuing");
    }
    lane.result = RunDrainageTransaction(&lane);
    // The inline path's window ends with the caller's NlCapGuard (SetupNetwork).
    return false;
}

// The lock base must be one directory every launcher converges on: app mount
// namespaces get a private view of /mnt/sandbox. Reached through
// /proc/1/root (assumes PID 1 is the system init), created on first use.
// No fallback to the plain path: a lock that cannot be global fails loudly.
// The directory fd stays usable across pivot_root.
static int OpenNetworkLockBaseDir()
{
    constexpr const char *initRootPath = "/proc/1/root";
    const int initRootFd = open(initRootPath, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (initRootFd < 0) {
        SANDBOX_LOGE("open init root failed: %{public}s", strerror(errno));
        return -1;
    }
    // mkdirat() resolves the whole relative path but only creates the last
    // component; init already provides /mnt and /mnt/sandbox at boot.
    if (mkdirat(initRootFd, NETWORK_LOCK_BASE_REL, NETWORK_LOCK_DIR_MODE) != 0 &&
        errno != EEXIST) {
        SANDBOX_LOGE("create network lock base in init namespace failed: %{public}s",
            strerror(errno));
        close(initRootFd);
        return -1;
    }
    const int fd = openat(initRootFd, NETWORK_LOCK_BASE_REL,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    const int saved = errno;
    close(initRootFd);
    if (fd < 0) {
        errno = saved;
        SANDBOX_LOGE("open network lock base in init namespace failed: %{public}s",
            strerror(errno));
    }
    return fd;
}

// Creates the lock directory under baseFd when missing and returns its fd.
static int EnsureNetworkLockDir(int baseFd)
{
    if (mkdirat(baseFd, NETWORK_LOCK_DIR_NAME, NETWORK_LOCK_DIR_MODE) != 0 &&
        errno != EEXIST) {
        SANDBOX_LOGE("create network lock dir failed: %{public}s", strerror(errno));
        return -1;
    }
    const int lockDirFd = openat(baseFd, NETWORK_LOCK_DIR_NAME,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (lockDirFd < 0) {
        SANDBOX_LOGE("open network lock dir failed: %{public}s", strerror(errno));
        return -1;
    }
    (void)fchmod(lockDirFd, NETWORK_LOCK_DIR_MODE);
    return lockDirFd;
}

// Creates the lock file and hands it to the base directory's owner, so every
// agent can lock its own byte in it. Same trust domain as the pool lock
// file: a replaced file splits the ledger.
static int CreateNetworkLockFile(int lockDirFd, const struct stat &baseStat)
{
    const int fileFd = openat(lockDirFd, NETWORK_LOCK_FILE_NAME,
        O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, NETWORK_LOCK_FILE_MODE);
    if (fileFd < 0) {
        SANDBOX_LOGE("create network lock file failed: %{public}s", strerror(errno));
        return -1;
    }
    (void)fchmod(fileFd, NETWORK_LOCK_FILE_MODE);
    if (geteuid() == ROOT_UID) {
        struct stat fileStat = {};
        if (fstat(fileFd, &fileStat) == 0 &&
            (fileStat.st_uid != baseStat.st_uid || fileStat.st_gid != baseStat.st_gid)) {
            (void)fchown(fileFd, baseStat.st_uid, baseStat.st_gid);
        }
    }
    return fileFd;
}

static off_t AgentLivenessLockOffset(uint32_t uid)
{
    // uid 0 maps to byte 1; the lock file is sparse and never resized.
    return static_cast<off_t>(uid) + 1;
}

static bool SetAgentLivenessLock(int fd, uint32_t uid, short type)
{
    if (fd < 0) {
        errno = EBADF;
        return false;
    }
    struct flock lock = {};
    lock.l_type = type;
    lock.l_whence = SEEK_SET;
    lock.l_start = AgentLivenessLockOffset(uid);
    lock.l_len = 1;
    return fcntl(fd, F_OFD_SETLK, &lock) == 0;
}

static bool AcquireAgentReadLock(int fd, uint32_t uid)
{
    const auto deadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(NETWORK_LOCK_TIMEOUT_MS);
    int savedErr = 0;
    while (std::chrono::steady_clock::now() <= deadline) {
        if (SetAgentLivenessLock(fd, uid, F_RDLCK)) {
            return true;
        }
        savedErr = errno;
        if (savedErr != EAGAIN && savedErr != EACCES) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::microseconds(NETWORK_LOCK_RETRY_US));
    }
    errno = savedErr;
    return false;
}

int SandboxManager::OpenNetworkLockDir()
{
    if (!netnsRequired_ || networkLockDirFd_ >= 0) {
        return SANDBOX_SUCCESS;
    }
    const int baseFd = OpenNetworkLockBaseDir();
    if (baseFd < 0) {
        return SANDBOX_ERR_NETWORK_LOCK_FAILED;
    }
    struct stat baseStat = {};
    if (fstat(baseFd, &baseStat) != 0) {
        const int saved = errno;
        close(baseFd);
        SANDBOX_LOGE("stat network lock base failed: %{public}s", strerror(saved));
        return SANDBOX_ERR_NETWORK_LOCK_FAILED;
    }
    const int lockDirFd = EnsureNetworkLockDir(baseFd);
    close(baseFd);
    if (lockDirFd < 0) {
        return SANDBOX_ERR_NETWORK_LOCK_FAILED;
    }
    const int fileFd = CreateNetworkLockFile(lockDirFd, baseStat);
    if (fileFd < 0) {
        close(lockDirFd);
        return SANDBOX_ERR_NETWORK_LOCK_FAILED;
    }
    if (!AcquireAgentReadLock(fileFd, config_.uid)) {
        const int lockErr = errno;
        close(fileFd);
        close(lockDirFd);
        SANDBOX_LOGE("acquire network agent liveness lock failed: %{public}s",
            strerror(lockErr));
        return SANDBOX_ERR_NETWORK_LOCK_FAILED;
    }
    SANDBOX_FDSAN_MARK(fileFd, SANDBOX_FDSAN_SITE_NET_AGENT_LOCK);
    networkAgentLockFd_ = fileFd;
    SANDBOX_FDSAN_MARK(lockDirFd, SANDBOX_FDSAN_SITE_NET_LOCK_DIR);
    networkLockDirFd_ = lockDirFd;
    return SANDBOX_SUCCESS;
}

void SandboxManager::CloseNetworkLockDir()
{
    // Every path through CleanupDrainage closes the lease; this is the
    // backstop for the exits that skip it (a launch that failed mid-way).
    ClosePortLease();
    if (networkAgentLockFd_ >= 0) {
        SANDBOX_FDSAN_CLOSE(networkAgentLockFd_, SANDBOX_FDSAN_SITE_NET_AGENT_LOCK);
        networkAgentLockFd_ = -1;
    }
    if (networkLockDirFd_ < 0) {
        return;
    }
    SANDBOX_FDSAN_CLOSE(networkLockDirFd_, SANDBOX_FDSAN_SITE_NET_LOCK_DIR);
    networkLockDirFd_ = -1;
}

int SandboxManager::SaveHostNetns()
{
    if (!netnsRequired_) {
        return SANDBOX_SUCCESS;
    }
    hostNetnsFd_ = open(NETNS_PATH, O_RDONLY | O_CLOEXEC);
    if (hostNetnsFd_ < 0) {
        std::cerr << "Error: open host netns " << NETNS_PATH << " failed: " <<
                      strerror(errno) << std::endl;
        SANDBOX_LOGE("open host netns %{public}s failed: %{public}s",
            NETNS_PATH, strerror(errno));
        return SANDBOX_ERR_NS_FAILED;
    }
    SANDBOX_FDSAN_MARK(hostNetnsFd_, SANDBOX_FDSAN_SITE_NS_NET_HOST);
    return SANDBOX_SUCCESS;
}

int SandboxManager::SaveSandboxNetns()
{
    if (!netnsRequired_) {
        return SANDBOX_SUCCESS;
    }
    sandboxNetnsFd_ = open(NETNS_PATH, O_RDONLY | O_CLOEXEC);
    if (sandboxNetnsFd_ < 0) {
        std::cerr << "Error: open sandbox netns " << NETNS_PATH << " failed: " <<
                      strerror(errno) << std::endl;
        SANDBOX_LOGE("open sandbox netns %{public}s failed: %{public}s",
            NETNS_PATH, strerror(errno));
        return SANDBOX_ERR_NS_FAILED;
    }
    SANDBOX_FDSAN_MARK(sandboxNetnsFd_, SANDBOX_FDSAN_SITE_NS_NET_SANDBOX);
    return SANDBOX_SUCCESS;
}

// A proxy endpoint is what brings the network up; without a sbxMark the
// sandbox leases its own subnet from the auto-allocation range.
const SandboxPolicyNetworkConfig *SandboxManager::FindNetworkProxyRules() const
{
    for (const SandboxPolicyRuleGroup &group : config_.policy.addOperationControlRuleGroups) {
        if (group.hasNetwork && !group.networkRules.proxyEndpoint.empty()) {
            return &group.networkRules;
        }
    }
    return nullptr;
}

/*
 * Both leases are taken in the parent, before the fork: OFD byte locks, so
 * their holder must outlive the exec - the parent stays as the monitor and
 * keeps the fds for the sandbox's runtime. Failing here also beats failing
 * in the child: a conflict ends the launch before anything is created.
 */
int SandboxManager::LeaseNetworkSubnet()
{
    if (!netnsRequired_) {
        return SANDBOX_SUCCESS;
    }
    networkResources_ = NetworkResources();
    if (networkLockDirFd_ < 0) {
        SANDBOX_LOGE("LeaseNetworkSubnet: network lock directory fd is invalid");
        return SANDBOX_ERR_NETWORK_LOCK_FAILED;
    }
    const SandboxPolicyNetworkConfig *networkRules = FindNetworkProxyRules();
    if (networkRules == nullptr) {
        SANDBOX_LOGE("LeaseNetworkSubnet: no network policy with a proxy endpoint");
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    const int ret = FillNetworkResources(*networkRules, config_.uid, networkLockDirFd_,
        networkResources_);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    return AcquirePortLease();
}

/*
 * The port lease is shared (F_RDLCK): every live sandbox on the port holds
 * a read on the same byte, so the return rules stay installed while any of
 * them needs them. The fd is the parent's alone - the fork copy is dropped
 * in the child - so a crash releases the reference by process death.
 */
int SandboxManager::AcquirePortLease()
{
    if (networkPortLockFd_ >= 0) {
        return SANDBOX_SUCCESS;
    }
    const int poolFd = OpenSubnetPoolLockFile(networkLockDirFd_);
    if (poolFd < 0) {
        return SANDBOX_ERR_NETWORK_LOCK_FAILED;
    }
    SANDBOX_FDSAN_MARK(poolFd, SANDBOX_FDSAN_SITE_NET_PORT_LOCK);
    const auto deadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(NETWORK_LOCK_TIMEOUT_MS);
    bool leased = false;
    while ((leased = SetPortLeaseLock(poolFd, networkResources_.proxyPort, F_RDLCK)) == false) {
        if (errno != EAGAIN && errno != EACCES) {
            SANDBOX_LOGE("AcquirePortLease: port lease lock failed: %{public}s", strerror(errno));
            break;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            SANDBOX_LOGE("AcquirePortLease: port lease wait timed out");
            break;
        }
        std::this_thread::sleep_for(std::chrono::microseconds(NETWORK_LOCK_RETRY_US));
    }
    if (!leased) {
        SANDBOX_FDSAN_CLOSE(poolFd, SANDBOX_FDSAN_SITE_NET_PORT_LOCK);
        return SANDBOX_ERR_NETWORK_LOCK_FAILED;
    }
    networkPortLockFd_ = poolFd;
    SANDBOX_LOGD("AcquirePortLease: port=%{public}u lease fd=%{public}d",
        static_cast<unsigned>(networkResources_.proxyPort), poolFd);
    return SANDBOX_SUCCESS;
}

void SandboxManager::ClosePortLease()
{
    if (networkPortLockFd_ < 0) {
        return;
    }
    SANDBOX_FDSAN_CLOSE(networkPortLockFd_, SANDBOX_FDSAN_SITE_NET_PORT_LOCK);
    networkPortLockFd_ = -1;
}

// Child side of the fork, same reason as DropInheritedSubnetLease: the fd
// must never reach the sandboxed command; the parent's copy keeps the lease.
void SandboxManager::DropInheritedPortLock()
{
    if (networkPortLockFd_ < 0) {
        return;
    }
    SANDBOX_LOGI("ForkAfterUnshare: child pid=%{public}d closed inherited port lease fd=%{public}d",
        getpid(), networkPortLockFd_);
    SANDBOX_FDSAN_CLOSE(networkPortLockFd_, SANDBOX_FDSAN_SITE_NET_PORT_LOCK);
    networkPortLockFd_ = -1;
}

// Child side of the fork: the fd must never reach the sandboxed command;
// the parent's copy keeps the lease.
void SandboxManager::DropInheritedSubnetLease()
{
    if (networkResources_.subnetLeaseFd < 0) {
        return;
    }
    SANDBOX_LOGI("ForkAfterUnshare: child pid=%{public}d closed inherited subnet lease fd=%{public}d",
        getpid(), networkResources_.subnetLeaseFd);
    SANDBOX_FDSAN_CLOSE(networkResources_.subnetLeaseFd,
        SANDBOX_FDSAN_SITE_NET_POOL_LOCK);
    networkResources_.subnetLeaseFd = -1;
}

// Runs in the forked child after pivot_root: veth pair first, then the
// drainage lane installs the rules, then the link steps.
int SandboxManager::SetupNetwork()
{
    // The raised NET_ADMIN/NET_RAW window ends with this function on every
    // path, including the early returns.
    NlCapGuard capGuard;
    int ret = PrepareNetworkParams();
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    if (!netnsRequired_) {
        SANDBOX_LOGD("SetupNetwork: no network namespace required, skipped");
        return SANDBOX_SUCCESS;
    }
    ret = CreateVethPair();
    if (ret != SANDBOX_SUCCESS) {
        TeardownNetwork();
        return ret;
    }
    uint32_t sandboxRouteTable = 0;
    ret = RunDrainageLane(sandboxRouteTable);
    if (ret == SANDBOX_SUCCESS) {
        networkResources_.hostBackRouteTable = sandboxRouteTable;
        ret = RunNetworkSetupSteps();
    }
    if (ret != SANDBOX_SUCCESS) {
        SANDBOX_LOGE("SetupNetwork: bring-up FAILED, rolling back, ret=%{public}d", ret);
        TeardownNetwork();
        return ret;
    }
    networkResources_.active = true;
    return SANDBOX_SUCCESS;
}

int SandboxManager::RunDrainageLane(uint32_t &sandboxRouteTable)
{
    DrainageLane lane;
    int ret = InitDrainageLane(lane, hostNetnsFd_, networkLockDirFd_,
        networkResources_.drainagePrefix, networkResources_.proxyPort);
    if (ret != SANDBOX_SUCCESS) {
        return ret;
    }
    pthread_t laneThread;
    const bool laneThreaded = StartDrainageLane(lane, laneThread);
    ret = WaitDrainageResources(&lane, sandboxRouteTable);
    if (laneThreaded) {
        pthread_join(laneThread, nullptr);
    }
    DestroyDrainageLane(lane);
    if (ret == SANDBOX_SUCCESS) {
        SANDBOX_LOGD("SetupNetwork: table=%{public}u priority=%{public}u", sandboxRouteTable,
            lane.returnRulePriority);
        ret = lane.result;
    }
    return ret;
}

int SandboxManager::PrepareNetworkParams()
{
    if (!netnsRequired_) {
        SANDBOX_LOGD("PrepareNetworkParams: no network namespace required, setup skipped");
        return SANDBOX_SUCCESS;  // netnsState stays UNKNOWN: no netns session ran
    }
    // The lease was taken by the parent; this fork only validates the
    // inherited resources and tracks where the process actually is.
    networkResources_.netnsState = NetnsState::SANDBOX;
    if (hostNetnsFd_ < 0 || sandboxNetnsFd_ < 0) {
        std::cerr << "Error: netns handles not saved before network setup" << std::endl;
        SANDBOX_LOGE("netns handles not saved before network setup");
        return SANDBOX_ERR_NS_FAILED;
    }
    if (networkResources_.sbxMark.empty()) {
        SANDBOX_LOGE("PrepareNetworkParams: leased network resources missing");
        return SANDBOX_ERR_CONFIG_INVALID;
    }
    return SANDBOX_SUCCESS;
}

// One RTM_NEWLINK creates the pair and moves the task end into the sandbox
// netns (IFLA_NET_NS_FD); a refused create leaves nothing behind. The host
// end's ifindex is looked up apart, with an ioctl that takes no rtnl lock;
// when that fails the teardown removes the pair. Names derive from uid and
// mark, and every sandbox has its own mark, so no other interface can go
// by them.
int SandboxManager::CreateVethPair()
{
    if (SwitchNetns(hostNetnsFd_, NetnsState::HOST) != SANDBOX_SUCCESS) {
        return SANDBOX_ERR_NS_FAILED;
    }

    // This sandbox holds the subnet's exclusive lease, so any same-name host
    // veth is a crashed predecessor's leftover; deleting it takes the pair
    // and its stale routes down. ENOENT is the ordinary fresh-boot case.
    const NlResult stale = NlDeleteLinkByName(networkResources_.vethHost);
    if (stale.Ok()) {
        SANDBOX_LOGW("CreateVethPair: removed stale veth %{public}s of a crashed sandbox",
            networkResources_.vethHost.c_str());
    } else if (stale.err != ENOENT) {
        SANDBOX_LOGW("CreateVethPair: stale veth %{public}s probe err=%{public}d",
            networkResources_.vethHost.c_str(), stale.err);
    }

    // A just-exited sandbox's veth is removed asynchronously by cleanup_net.
    // Wait briefly for a same-name link to disappear before treating EEXIST
    // as a real sandbox conflict.
    const auto retryDeadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(VETH_CREATE_RETRY_TIMEOUT_MS);
    NlResult r = NlCreateVeth(networkResources_.vethHost, networkResources_.vethTask,
        sandboxNetnsFd_);
    while (!r.Ok() && r.err == EEXIST &&
        std::chrono::steady_clock::now() < retryDeadline) {
        std::this_thread::sleep_for(std::chrono::microseconds(VETH_CREATE_RETRY_US));
        r = NlCreateVeth(networkResources_.vethHost, networkResources_.vethTask,
            sandboxNetnsFd_);
    }
    if (!r.Ok()) {
        SANDBOX_LOGE("CreateVethPair: veth create FAILED err=%{public}d detail=%{public}s",
            r.err, r.detail.c_str());
        return r.err == EEXIST ? SANDBOX_ERR_NETWORK_MARK_CONFLICT :
            SANDBOX_ERR_NETWORK_VETH_FAILED;
    }
    networkResources_.vethCreated = true;
    r = NlIfIndexByIoctl(networkResources_.vethHost, networkResources_.vethHostIfIndex);
    if (!r.Ok()) {
        SANDBOX_LOGE("CreateVethPair: host end %{public}s index lookup FAILED err=%{public}d",
            networkResources_.vethHost.c_str(), r.err);
        return SANDBOX_ERR_NETWORK_VETH_FAILED;
    }
    return SANDBOX_SUCCESS;
}

// Writes the host veth end's route_localnet knob: enabled lets the DNAT to
// 127.0.0.1 route on that interface, disabled restores the kernel's martian
// protection. False leaves errno from the failing step.
static bool SetVethRouteLocalnet(const std::string &ifname, bool enabled)
{
    const std::string path = std::string("/proc/sys/net/ipv4/conf/") + ifname + "/route_localnet";
    const int fd = open(path.c_str(), O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    const char enabledText[] = "1\n";
    const char disabledText[] = "0\n";
    const char *text = enabled ? enabledText : disabledText;
    const size_t textLen = strlen(text);
    const ssize_t written = write(fd, text, textLen);
    const int saved = errno;
    close(fd);
    if (written != static_cast<ssize_t>(textLen)) {
        errno = saved;
        return false;
    }
    return true;
}

int SandboxManager::ConfigureHostLink()
{
    NlResult r = NlConfigureHostInterface(networkResources_.vethHostIfIndex);
    if (!r.Ok()) {
        SANDBOX_LOGE("ConfigureHostLink: FAILED err=%{public}d detail=%{public}s",
            r.err, r.detail.c_str());
        return SANDBOX_ERR_NETWORK_LINK_FAILED;
    }
    r = NlGetInterfaceMac(networkResources_.vethHost, networkResources_.vethHostMac);
    if (!r.Ok()) {
        SANDBOX_LOGE("ConfigureHostLink: read host MAC failed err=%{public}d detail=%{public}s",
            r.err, r.detail.c_str());
        return SANDBOX_ERR_NETWORK_LINK_FAILED;
    }
    if (!SetVethRouteLocalnet(networkResources_.vethHost, true)) {
        SANDBOX_LOGE("ConfigureHostLink: enable route_localnet on %{public}s failed: %{public}s",
            networkResources_.vethHost.c_str(), strerror(errno));
        return SANDBOX_ERR_NETWORK_LINK_FAILED;
    }
    return SANDBOX_SUCCESS;
}

int SandboxManager::AddHostBackRoute()
{
    if (networkResources_.hostBackRouteTable == 0) {
        SANDBOX_LOGE("AddHostBackRoute: global sandbox table is unavailable");
        return SANDBOX_ERR_NETWORK_ROUTE_FAILED;
    }
    NlResult r = NlAddNeighborV4(networkResources_.sbxMark, networkResources_.vethTaskMac,
        networkResources_.vethHostIfIndex);
    if (!r.Ok()) {
        SANDBOX_LOGE("AddHostBackRoute: install static neighbour %{public}s FAILED err=%{public}d "
            "detail=%{public}s", networkResources_.sbxMark.c_str(), r.err, r.detail.c_str());
        return SANDBOX_ERR_NETWORK_LINK_FAILED;
    }
    // A just-exited sandbox's host route disappears asynchronously with its
    // veth. Retry EEXIST briefly; a live conflict still reaches the timeout.
    const auto retryDeadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(HOST_ROUTE_ADD_RETRY_TIMEOUT_MS);
    r = NlAddHostRouteV4(networkResources_.sbxMark, networkResources_.vethHostIfIndex,
        networkResources_.hostBackRouteTable);
    while (!r.Ok() && r.err == EEXIST &&
        std::chrono::steady_clock::now() < retryDeadline) {
        std::this_thread::sleep_for(std::chrono::microseconds(HOST_ROUTE_ADD_RETRY_US));
        r = NlAddHostRouteV4(networkResources_.sbxMark, networkResources_.vethHostIfIndex,
            networkResources_.hostBackRouteTable);
    }
    if (!r.Ok()) {
        const NlResult rollback = NlDelNeighborV4(networkResources_.sbxMark,
            networkResources_.vethHostIfIndex);
        if (!rollback.Ok()) {
            SANDBOX_LOGW("AddHostBackRoute: rollback static neighbour %{public}s err=%{public}d",
                networkResources_.sbxMark.c_str(), rollback.err);
        }
        if (r.err == EEXIST) {
            SANDBOX_LOGE("AddHostBackRoute: %{public}s/32 already exists in table %{public}u",
                networkResources_.sbxMark.c_str(),
                static_cast<unsigned>(networkResources_.hostBackRouteTable));
            return SANDBOX_ERR_NETWORK_MARK_CONFLICT;
        }
        SANDBOX_LOGE("AddHostBackRoute: install %{public}s/32 in table %{public}u FAILED "
            "err=%{public}d detail=%{public}s", networkResources_.sbxMark.c_str(),
            static_cast<unsigned>(networkResources_.hostBackRouteTable), r.err,
            r.detail.c_str());
        return SANDBOX_ERR_NETWORK_ROUTE_FAILED;
    }
    networkResources_.hostBackRouteInstalled = true;
    return SANDBOX_SUCCESS;
}

int SandboxManager::EnterSandboxNetns()
{
    return SwitchNetns(sandboxNetnsFd_, NetnsState::SANDBOX);
}

int SandboxManager::EnterHostNetns()
{
    return SwitchNetns(hostNetnsFd_, NetnsState::HOST);
}

// lo up, task end up/addressed, permanent gateway neighbour, default route.
int SandboxManager::ConfigureSandboxLink()
{
    uint32_t taskIfIndex = 0;
    NlResult r = NlIfIndexByIoctl(networkResources_.vethTask, taskIfIndex);
    if (!r.Ok() || taskIfIndex == 0) {
        SANDBOX_LOGE("ConfigureSandboxLink: task link lookup FAILED err=%{public}d", r.err);
        return SANDBOX_ERR_NETWORK_LINK_FAILED;
    }
    r = NlGetInterfaceMac(networkResources_.vethTask, networkResources_.vethTaskMac);
    if (!r.Ok()) {
        SANDBOX_LOGE("ConfigureSandboxLink: read task MAC failed err=%{public}d detail=%{public}s",
            r.err, r.detail.c_str());
        return SANDBOX_ERR_NETWORK_LINK_FAILED;
    }
    NlSandboxInterfaceConfig ifaceConfig;
    ifaceConfig.loIfIndex = LOOPBACK_IFINDEX;
    ifaceConfig.taskIfIndex = taskIfIndex;
    ifaceConfig.taskIp = networkResources_.sbxMark;
    ifaceConfig.prefixLen = networkResources_.taskPrefixLen;
    ifaceConfig.gatewayIp = networkResources_.taskGatewayIP;
    ifaceConfig.gatewayMac = networkResources_.vethHostMac;
    r = NlConfigureSandboxInterfaces(ifaceConfig);
    if (!r.Ok()) {
        SANDBOX_LOGE("ConfigureSandboxLink: FAILED err=%{public}d detail=%{public}s",
            r.err, r.detail.c_str());
        return SANDBOX_ERR_NETWORK_LINK_FAILED;
    }
    networkResources_.defaultRouteConfigured = true;
    return SANDBOX_SUCCESS;
}

int SandboxManager::RunNetworkSetupSteps()
{
    using NetSetupStep = int (SandboxManager::*)();
    static const NetSetupStep setupSteps[] = {
        &SandboxManager::ConfigureHostLink,
        &SandboxManager::EnterSandboxNetns,
        &SandboxManager::ConfigureSandboxLink,
        &SandboxManager::EnterHostNetns,
        &SandboxManager::AddHostBackRoute,
        &SandboxManager::EnterSandboxNetns,
    };
    for (const NetSetupStep step : setupSteps) {
        const int ret = (this->*step)();
        if (ret != SANDBOX_SUCCESS) {
            return ret;
        }
    }
    return SANDBOX_SUCCESS;
}

// Tracks where the process is, so a switch to where it already is is a no-op.
int SandboxManager::SwitchNetns(int fd, NetnsState target)
{
    if (networkResources_.netnsState == target) {
        return SANDBOX_SUCCESS;
    }
    if (fd < 0) {
        SANDBOX_LOGE("SwitchNetns: invalid fd=%{public}d", fd);
        return SANDBOX_ERR_NS_FAILED;
    }
    if (setns(fd, CLONE_NEWNET) != 0) {
        SANDBOX_LOGE("SwitchNetns: setns(fd=%{public}d) failed: %{public}s", fd,
            strerror(errno));
        return SANDBOX_ERR_NS_FAILED;
    }
    networkResources_.netnsState = target;
    return SANDBOX_SUCCESS;
}

void SandboxManager::ReleaseNetnsFds()
{
    if (hostNetnsFd_ >= 0) {
        SANDBOX_FDSAN_CLOSE(hostNetnsFd_, SANDBOX_FDSAN_SITE_NS_NET_HOST);
        hostNetnsFd_ = -1;
    }
    if (sandboxNetnsFd_ >= 0) {
        SANDBOX_FDSAN_CLOSE(sandboxNetnsFd_, SANDBOX_FDSAN_SITE_NS_NET_SANDBOX);
        sandboxNetnsFd_ = -1;
    }
}

// The task end by name, from the sandbox netns; its removal takes the whole
// pair. By name throughout, not by an ifindex: an ifindex is recycled once
// its device is gone, the name of a pair this run created is not.
void SandboxManager::DeleteOwnVethPair()
{
    const NlResult r = NlDeleteLinkByName(networkResources_.vethTask);
    if (!r.Ok()) {
        SANDBOX_LOGW("DeleteOwnVethPair: delete task veth %{public}s err=%{public}d",
            networkResources_.vethTask.c_str(), r.err);
    }
    if (SwitchNetns(hostNetnsFd_, NetnsState::HOST) != SANDBOX_SUCCESS) {
        SANDBOX_LOGW("DeleteOwnVethPair: host netns unavailable, the host back route and the "
                     "host veth end could not be removed");
        return;
    }
    // Ahead of the veth: it must go even if the link delete below fails.
    if (networkResources_.hostBackRouteInstalled) {
        const NlResult route = NlDelHostRouteV4(networkResources_.sbxMark,
            networkResources_.vethHostIfIndex, networkResources_.hostBackRouteTable);
        if (!route.Ok()) {
            SANDBOX_LOGW("DeleteOwnVethPair: delete host back route %{public}s/32 via ifindex "
                "%{public}u in table %{public}u err=%{public}d", networkResources_.sbxMark.c_str(),
                static_cast<unsigned>(networkResources_.vethHostIfIndex),
                static_cast<unsigned>(networkResources_.hostBackRouteTable), route.err);
        }
        const NlResult neighbour = NlDelNeighborV4(networkResources_.sbxMark,
            networkResources_.vethHostIfIndex);
        if (!neighbour.Ok()) {
            SANDBOX_LOGW("DeleteOwnVethPair: delete static neighbour %{public}s err=%{public}d",
                networkResources_.sbxMark.c_str(), neighbour.err);
        }
        networkResources_.hostBackRouteInstalled = false;
    }
    // Restore the martian protection the DNAT needed, ahead of the veth:
    // best-effort, the knob disappears with the interface anyway.
    if (!SetVethRouteLocalnet(networkResources_.vethHost, false)) {
        SANDBOX_LOGD("DeleteOwnVethPair: reset route_localnet on %{public}s unavailable",
            networkResources_.vethHost.c_str());
    }
    if (!r.Ok()) {
        const NlResult host = NlDeleteLinkByName(networkResources_.vethHost);
        if (!host.Ok()) {
            SANDBOX_LOGW("DeleteOwnVethPair: delete host veth %{public}s err=%{public}d",
                networkResources_.vethHost.c_str(), host.err);
        }
    }
    if (SwitchNetns(sandboxNetnsFd_, NetnsState::SANDBOX) != SANDBOX_SUCCESS) {
        SANDBOX_LOGW("DeleteOwnVethPair: back into the sandbox netns failed");
    }
}

/*
 * Best-effort, for the failed bring-up and Cleanup alike. The deletes are
 * unconditional and run by name, treating absent as success: the
 * sandbox-side datagram carries several messages in one send, and a
 * refusal partway through leaves the earlier ones applied without their
 * flags set. The name gates keep a second call from doing anything. The
 * drainage rules stay: shared per app, removed by CleanupDrainage. Reached
 * by a late failure, after SetUidGid, the calls fail for lack of
 * capabilities - expected, not a leak: process exit takes the netns down.
 */
void SandboxManager::TeardownNetwork()
{
    // A failed bring-up may have left the process in the host netns.
    if (sandboxNetnsFd_ >= 0) {
        SwitchNetns(sandboxNetnsFd_, NetnsState::SANDBOX);
    }
    if (!networkResources_.taskGatewayIP.empty()) {
        const NlResult r = NlDelDefaultRouteV4(networkResources_.taskGatewayIP);
        if (!r.Ok()) {
            SANDBOX_LOGW("TeardownNetwork: delete default route err=%{public}d", r.err);
        }
        networkResources_.defaultRouteConfigured = false;
    }
    if (!networkResources_.vethTask.empty()) {
        DeleteOwnVethPair();
        networkResources_.vethCreated = false;
    }
    // The /30 lease goes with the fd; the pool byte lock is its record.
    ReleaseSubnetLease(networkResources_);
    // Record where the process really is, not where it should be.
    const NetnsState finalNetnsState = networkResources_.netnsState;
    networkResources_ = NetworkResources();
    networkResources_.netnsState = finalNetnsState;
}

static bool IsBase32NameChar(char value)
{
    // strchr would happily report the terminating NUL as a match.
    return value != '\0' && strchr(BASE32_ALPHABET, value) != nullptr;
}

static bool IsSandboxHostVethName(const char *name)
{
    if (name == nullptr || strlen(name) != VETH_NAME_LEN ||
        name[0] != VETH_HOST_PREFIX[0]) {
        return false;
    }
    for (size_t i = 1; i < VETH_NAME_LEN; i++) {
        if (!IsBase32NameChar(name[i])) {
            return false;
        }
    }
    return true;
}

// Drops the shared read lock, then probes the uid byte with an exclusive
// lock: a refusal means another sandbox of this agent is still alive, and
// an undecided probe keeps the rules (fail closed).
static bool OtherSameAgentSandboxAlive(int lockFd, uint32_t uid)
{
    if (!SetAgentLivenessLock(lockFd, uid, F_UNLCK)) {
        SANDBOX_LOGW("CleanupDrainage: release agent read lock failed: %{public}s",
            strerror(errno));
        return true;
    }
    if (SetAgentLivenessLock(lockFd, uid, F_WRLCK)) {
        return false;
    }
    if (errno == EAGAIN || errno == EACCES) {
        return true;
    }
    SANDBOX_LOGW("CleanupDrainage: probe agent liveness failed: %{public}s", strerror(errno));
    return true;
}

// Drops the port read lock, then probes the byte with a non-blocking
// exclusive lock: success proves this was the last live user - a new
// bring-up cannot race the reclaim, because the write lock is held through
// the rule deletion. Any refusal or undecided probe keeps the rules (fail
// closed).
static bool PortStillInUse(int fd, uint16_t port)
{
    if (!SetPortLeaseLock(fd, port, F_UNLCK)) {
        SANDBOX_LOGW("CleanupDrainage: release port read lock failed: %{public}s",
            strerror(errno));
        return true;
    }
    if (SetPortLeaseLock(fd, port, F_WRLCK)) {
        return false;
    }
    if (errno == EAGAIN || errno == EACCES) {
        return true;
    }
    SANDBOX_LOGW("CleanupDrainage: probe port lease failed: %{public}s", strerror(errno));
    return true;
}

/*
 * The parent's cleanup pass, after TeardownNetwork reset the per-sandbox
 * resources. Two last-user proofs, both O(1) lock probes: the port lease
 * byte decides the port's return rules (the exclusive hold through the
 * deletion fences a concurrent bring-up), the agent uid byte decides the
 * app's drainage chains. Every failure keeps the shared rules: idempotently
 * reused by the next sandbox of the same app/port. The residual - an app
 * or port that never runs again - keeps dead rules nothing else matches;
 * a startup-time sweep of such orphans was judged not worth its
 * complexity.
 */
void SandboxManager::CleanupDrainage()
{
    if (!netnsRequired_) {
        return;
    }
    // The raised window ends with this function on every path; it also
    // releases whatever TeardownNetwork's netlink calls raised just before.
    NlCapGuard capGuard;
    if (networkResources_.netnsState != NetnsState::HOST &&
        SwitchNetns(hostNetnsFd_, NetnsState::HOST) != SANDBOX_SUCCESS) {
        SANDBOX_LOGE("CleanupDrainage: cannot switch to host netns");
        return;
    }
    if (networkAgentLockFd_ < 0) {
        SANDBOX_LOGE("CleanupDrainage: agent liveness lock unavailable, rules stay");
        return;
    }
    const SandboxPolicyNetworkConfig *networkRules = FindNetworkProxyRules();
    if (networkRules == nullptr) {
        return;
    }
    if (networkPortLockFd_ >= 0) {
        uint16_t proxyPort = 0;
        if (ValidateProxyEndpoint(*networkRules, proxyPort) != SANDBOX_SUCCESS) {
            SANDBOX_LOGE("CleanupDrainage: proxy endpoint no longer valid, rules stay");
            ClosePortLease();
        } else if (PortStillInUse(networkPortLockFd_, proxyPort)) {
            ClosePortLease();
        } else if (!RemoveReturnRulesForPort(proxyPort)) {
            SANDBOX_LOGE("CleanupDrainage: remove return rules for port=%{public}u FAILED",
                static_cast<unsigned>(proxyPort));
            // The write lock goes only with the fd close below, so a late
            // bring-up is still fenced while the deletion ran.
            ClosePortLease();
        } else {
            SANDBOX_LOGD("CleanupDrainage: reclaimed return rules of port=%{public}u",
                static_cast<unsigned>(proxyPort));
            ClosePortLease();
        }
    }
    // The app's drainage chains go only when this was the app's last live
    // sandbox; XtRemoveDrainage takes its own per-table locks.
    if (!OtherSameAgentSandboxAlive(networkAgentLockFd_, config_.uid)) {
        if (!XtRemoveDrainage(MakeDrainagePrefix(config_.uid), networkLockDirFd_)) {
            SANDBOX_LOGE("CleanupDrainage: remove drainage rules FAILED");
        }
    }
}

void ApplyNetworkProxyEnv(std::map<std::string, std::string> &env, const NetworkResources &resources)
{
    if (!resources.active || resources.taskGatewayIP.empty() || resources.proxyPort == 0) {
        return;
    }
    const std::string proxyAddress = resources.taskGatewayIP + ":" + std::to_string(resources.proxyPort);
    const std::string httpProxyUrl = std::string(PROXY_HTTP_URL_PREFIX) + proxyAddress;
    for (const char *key : PROXY_HTTP_ENV_KEYS) {
        env[key] = httpProxyUrl;
    }
    const std::string socks5ProxyUrl = std::string(PROXY_SOCKS5_URL_PREFIX) + proxyAddress;
    for (const char *key : PROXY_SOCKS5_ENV_KEYS) {
        env[key] = socks5ProxyUrl;
    }
    for (const char *key : PROXY_HOSTPORT_ENV_KEYS) {
        env[key] = proxyAddress;
    }
    for (const char *key : PROXY_NO_PROXY_KEYS) {
        env[key] = PROXY_NO_PROXY_VALUE;
    }
}

} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS

