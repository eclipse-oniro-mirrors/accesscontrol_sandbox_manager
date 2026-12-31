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

#include "network/sandbox_netlink.h"

#include "network/sandbox_net.h"
#include "sandbox_log.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <utility>

#include <arpa/inet.h>
#include <net/if.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/capability.h>
#include <linux/fib_rules.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>

#include <securec.h>

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {
// Not in the uapi headers; fixed in the veth netlink ABI.
constexpr uint16_t IFLA_VETH_INFO_PEER_LOCAL = 1;
constexpr size_t RECV_BUF_SIZE = 64 * 1024;
constexpr int DEFAULT_DEADLINE_MS = 3000;
constexpr size_t IPV4_LEN = 4;
constexpr uint32_t CAP_U32_BITS = 32;
// The effective set the thread had before its first raise, so the network
// work's end can put the calling thread back where it was. Per thread:
// capabilities are, so the bookkeeping is.
struct NlCapSave {
    bool saved = false;
    uint32_t effective[2] = {0, 0};
};
static thread_local NlCapSave g_netCapSave;
// The two capabilities the netlink work needs raised.
constexpr uint64_t NL_WANTED_CAPS = (1ULL << CAP_NET_ADMIN) | (1ULL << CAP_NET_RAW);

// Capabilities are per thread, so the calling thread raises its own.
bool NlEnsureNetAdminCaps()
{
    struct __user_cap_header_struct hdr;
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3] = {};
    if (syscall(SYS_capget, &hdr, data) != 0) {
        return false;
    }
    const uint64_t permitted = static_cast<uint64_t>(data[0].permitted) |
        (static_cast<uint64_t>(data[1].permitted) << CAP_U32_BITS);
    if ((permitted & NL_WANTED_CAPS) != NL_WANTED_CAPS) {
        return false;  // not ours to raise; the first netlink call reports the EPERM
    }
    const uint64_t effective = static_cast<uint64_t>(data[0].effective) |
        (static_cast<uint64_t>(data[1].effective) << CAP_U32_BITS);
    if ((effective & NL_WANTED_CAPS) == NL_WANTED_CAPS) {
        return true;  // already effective, nothing to do
    }
    // Remember the pre-raise effective set once; the matching release
    // drops only what this module raised on top of it.
    if (!g_netCapSave.saved) {
        g_netCapSave.effective[0] = data[0].effective;
        g_netCapSave.effective[1] = data[1].effective;
        g_netCapSave.saved = true;
    }
    // Only the two wanted bits; every other effective bit stays as it was.
    data[0].effective |= static_cast<uint32_t>(NL_WANTED_CAPS & 0xFFFFFFFFu);
    data[1].effective |= static_cast<uint32_t>(NL_WANTED_CAPS >> CAP_U32_BITS);
    if (syscall(SYS_capset, &hdr, data) != 0) {
        SANDBOX_LOGW("netlink: raising CAP_NET_ADMIN/CAP_NET_RAW failed: %{public}s", strerror(errno));
        return false;
    }
    return true;
}

void NlReleaseNetAdminCaps()
{
    if (!g_netCapSave.saved) {
        return;  // this thread never raised them
    }
    g_netCapSave.saved = false;
    struct __user_cap_header_struct hdr;
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3] = {};
    if (syscall(SYS_capget, &hdr, data) != 0) {
        return;
    }
    // Drop only the two bits this module raised and the pre-raise set did
    // not already carry: an interleaved capset by other code - raising bits
    // of its own, or lowering ours - must survive the release untouched.
    const uint64_t saved = static_cast<uint64_t>(g_netCapSave.effective[0]) |
        (static_cast<uint64_t>(g_netCapSave.effective[1]) << CAP_U32_BITS);
    uint64_t effective = static_cast<uint64_t>(data[0].effective) |
        (static_cast<uint64_t>(data[1].effective) << CAP_U32_BITS);
    effective &= ~(NL_WANTED_CAPS & ~saved);
    data[0].effective = static_cast<uint32_t>(effective & 0xFFFFFFFFu);
    data[1].effective = static_cast<uint32_t>(effective >> CAP_U32_BITS);
    if (syscall(SYS_capset, &hdr, data) != 0) {
        SANDBOX_LOGW("netlink: releasing CAP_NET_ADMIN/CAP_NET_RAW failed: %{public}s",
            strerror(errno));
    }
}

// ---- NlBuilder ----
NlBuilder::NlBuilder(size_t reserve)
{
    buf_.reserve(reserve);
}

void NlBuilder::NewMsg(uint16_t type, uint16_t flags)
{
    FinishMsg();  // close a forgotten message, if any
    msgStart_ = buf_.size();
    buf_.resize(msgStart_ + sizeof(nlmsghdr));
    nlmsghdr *hdr = reinterpret_cast<nlmsghdr *>(buf_.data() + msgStart_);
    hdr->nlmsg_len = sizeof(nlmsghdr);
    hdr->nlmsg_type = type;
    hdr->nlmsg_flags = flags;
    hdr->nlmsg_seq = seq_;
    hdr->nlmsg_pid = 0;
    seq_++;
    msgCount_++;
    msgOpen_ = true;
}

void NlBuilder::PutAttr(uint16_t type, const void *data, size_t len)
{
    if (NLA_HDRLEN + len > UINT16_MAX) {
        failed_ = true;  // the u16 length field would wrap: never send it
        return;
    }
    const size_t start = buf_.size();
    buf_.resize(start + NLA_HDRLEN + NLA_ALIGN(len));
    struct nlattr *attr = reinterpret_cast<nlattr *>(buf_.data() + start);
    attr->nla_type = type;
    attr->nla_len = static_cast<uint16_t>(NLA_HDRLEN + len);
    if (len > 0 && memcpy_s(buf_.data() + start + NLA_HDRLEN, len, data, len) != 0) {
        failed_ = true;  // never send a datagram whose attribute is truncated
        return;
    }
}

void NlBuilder::PutAttrU32(uint16_t type, uint32_t value)
{
    PutAttr(type, &value, sizeof(value));
}

void NlBuilder::PutAttrU8(uint16_t type, uint8_t value)
{
    PutAttr(type, &value, sizeof(value));
}

void NlBuilder::PutAttrStrZ(uint16_t type, const char *str)
{
    PutAttr(type, str, strlen(str) + 1);
}

size_t NlBuilder::BeginNested(uint16_t type)
{
    return BeginBlob(type | NLA_F_NESTED);
}

size_t NlBuilder::BeginBlob(uint16_t type)
{
    const size_t start = buf_.size();
    buf_.resize(start + NLA_HDRLEN);
    struct nlattr *attr = reinterpret_cast<nlattr *>(buf_.data() + start);
    attr->nla_type = type;
    attr->nla_len = NLA_HDRLEN;
    return start;
}

void NlBuilder::FinishNested(size_t anchor)
{
    const size_t len = buf_.size() - anchor;
    if (len > UINT16_MAX) {
        failed_ = true;  // the u16 length field would wrap: never send it
        return;
    }
    struct nlattr *attr = reinterpret_cast<nlattr *>(buf_.data() + anchor);
    attr->nla_len = static_cast<uint16_t>(len);
}

void NlBuilder::FinishMsg()
{
    if (!msgOpen_) {
        return;
    }
    nlmsghdr *hdr = reinterpret_cast<nlmsghdr *>(buf_.data() + msgStart_);
    hdr->nlmsg_len = static_cast<uint32_t>(buf_.size() - msgStart_);
    buf_.resize(NLMSG_ALIGN(buf_.size()));
    msgOpen_ = false;
}

std::vector<uint8_t> &&NlBuilder::Take()
{
    FinishMsg();
    if (failed_) {
        buf_.clear();
        buf_.shrink_to_fit();
    }
    return std::move(buf_);
}

// ---- NlAttrView ----
NlAttrView::NlAttrView(const void *data, size_t len)
    : data_(static_cast<const uint8_t *>(data)), len_(len)
{
}

const void *NlAttrView::Next(uint16_t &type, size_t &len)
{
    while (pos_ + NLA_HDRLEN <= len_) {
        const struct nlattr *attr = reinterpret_cast<const nlattr *>(data_ + pos_);
        const size_t attrLen = attr->nla_len;
        if (attrLen < NLA_HDRLEN || pos_ + attrLen > len_) {
            return nullptr;  // malformed stream, stop rather than guess
        }
        type = attr->nla_type & NLA_TYPE_MASK;
        len = attrLen - NLA_HDRLEN;
        const void *payload = data_ + pos_ + NLA_HDRLEN;
        pos_ += NLA_ALIGN(attrLen);
        return payload;
    }
    return nullptr;
}

// ---- NlSocket: the request/reply transport ----
NlSocket::~NlSocket()
{
    Close();
}

bool NlSocket::Open(int protocol)
{
    Close();
    (void)NlEnsureNetAdminCaps();
    fd_ = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);
    if (fd_ < 0) {
        return false;
    }
    struct sockaddr_nl local = {};
    local.nl_family = AF_NETLINK;
    if (bind(fd_, reinterpret_cast<struct sockaddr *>(&local), sizeof(local)) != 0) {
        Close();
        return false;
    }
    return true;
}

void NlSocket::Close()
{
    if (fd_ >= 0) {
        close(fd_);
        fd_ = -1;
    }
}

static bool NlSendAll(int fd, const std::vector<uint8_t> &buf, NlResult &res)
{
    struct sockaddr_nl kernel = {};
    kernel.nl_family = AF_NETLINK;
    struct iovec iov = { const_cast<uint8_t *>(buf.data()), buf.size() };
    struct msghdr msg = {};
    msg.msg_name = &kernel;
    msg.msg_namelen = sizeof(kernel);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    ssize_t sent = 0;
    do {
        sent = sendmsg(fd, &msg, 0);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) {
        res.err = errno;
        res.detail = "netlink sendmsg failed";
        return false;
    }
    if (static_cast<size_t>(sent) != buf.size()) {
        res.err = EIO;
        res.detail = "netlink sendmsg short write";
        return false;
    }
    return true;
}

// Waits for the socket to become readable before the deadline. EINTR leaves
// res clean, so the caller waits again.
static bool NlWaitReadable(int fd, const std::chrono::steady_clock::time_point &endTime,
    NlResult &res)
{
    struct pollfd pfd = { fd, POLLIN, 0 };
    const int64_t remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
        endTime - std::chrono::steady_clock::now()).count();
    if (remaining <= 0) {
        res.err = ETIMEDOUT;
        res.detail = "netlink reply deadline passed";
        return false;
    }
    const int ready = poll(&pfd, 1, static_cast<int>(remaining));
    if (ready == 0) {
        res.err = ETIMEDOUT;
        res.detail = "netlink reply deadline passed";
        return false;
    }
    if (ready < 0) {
        if (errno != EINTR) {
            res.err = errno;
            res.detail = "netlink poll failed";
        }
        return false;
    }
    return true;
}

// Receives one datagram; a truncated one is refused rather than parsed.
static bool NlReceiveDatagram(int fd, std::vector<uint8_t> &buf, NlResult &res)
{
    struct sockaddr_nl kernel = {};
    struct iovec riov = { buf.data(), buf.size() };
    struct msghdr rmsg = {};
    rmsg.msg_name = &kernel;
    rmsg.msg_namelen = sizeof(kernel);
    rmsg.msg_iov = &riov;
    rmsg.msg_iovlen = 1;
    ssize_t n = 0;
    do {
        n = recvmsg(fd, &rmsg, 0);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        res.err = errno;
        res.detail = "netlink recvmsg failed";
        return false;
    }
    if (n == 0) {
        res.err = ECONNRESET;
        res.detail = "netlink peer closed";
        return false;
    }
    if (rmsg.msg_flags & MSG_TRUNC) {
        res.err = EMSGSIZE;
        res.detail = "netlink reply longer than the receive buffer";
        return false;
    }
    if (rmsg.msg_namelen != sizeof(kernel) || kernel.nl_family != AF_NETLINK ||
        kernel.nl_pid != 0 || kernel.nl_groups != 0) {
        res.err = EPROTO;
        res.detail = "netlink reply not from the kernel";
        return false;
    }
    buf.resize(static_cast<size_t>(n));
    return true;
}

static bool NlRecvOne(int fd, std::vector<uint8_t> &buf,
    const std::chrono::steady_clock::time_point &endTime, NlResult &res)
{
    return NlWaitReadable(fd, endTime, res) && NlReceiveDatagram(fd, buf, res);
}

// The request datagram's sequence numbers: every reply must carry one of
// them. A message with a sequence we did not send is refused rather than
// parsed, so an injected datagram cannot steer the caller's decisions.
static void CollectRequestSeqs(const std::vector<uint8_t> &buf, std::vector<uint32_t> &seqs)
{
    const nlmsghdr *hdr = reinterpret_cast<const nlmsghdr *>(buf.data());
    uint32_t left = static_cast<uint32_t>(buf.size());
    while (NLMSG_OK(hdr, left)) {
        seqs.push_back(hdr->nlmsg_seq);
        hdr = NLMSG_NEXT(hdr, left);
    }
}

static bool SeqWasRequested(const std::vector<uint32_t> &seqs, uint32_t seq)
{
    return std::find(seqs.begin(), seqs.end(), seq) != seqs.end();
}

// Acks count up; a negative NLMSG_ERROR fails the round trip.
static bool NlParseReply(std::vector<uint8_t> &buf, size_t &acks,
    const std::vector<uint32_t> &requestSeqs,
    std::vector<std::vector<uint8_t>> *outData, NlResult &res)
{
    const nlmsghdr *hdr = reinterpret_cast<const nlmsghdr *>(buf.data());
    uint32_t left = static_cast<uint32_t>(buf.size());
    while (NLMSG_OK(hdr, left)) {
        if (!SeqWasRequested(requestSeqs, hdr->nlmsg_seq)) {
            res.err = EPROTO;
            res.detail = "netlink reply with a sequence we did not send";
            return false;
        }
        if (hdr->nlmsg_type == NLMSG_ERROR) {
            // NLMSG_OK guarantees the header only.
            if (hdr->nlmsg_len < NLMSG_HDRLEN + sizeof(nlmsgerr)) {
                res.err = EPROTO;
                res.detail = "netlink error reply without its payload";
                return false;
            }
            const nlmsgerr *err = static_cast<const nlmsgerr *>(NLMSG_DATA(hdr));
            if (err->error == 0) {
                acks++;
            } else {
                res.err = -err->error;
                res.detail = "netlink refused msg type " +
                    std::to_string(err->msg.nlmsg_type) + " seq " +
                    std::to_string(err->msg.nlmsg_seq);
                return false;
            }
        } else if (hdr->nlmsg_type != NLMSG_NOOP && hdr->nlmsg_type != NLMSG_DONE) {
            if (outData != nullptr) {
                const uint8_t *begin = reinterpret_cast<const uint8_t *>(hdr);
                outData->emplace_back(begin, begin + hdr->nlmsg_len);
            }
        }
        hdr = NLMSG_NEXT(hdr, left);
    }
    return true;
}

// The DONE message carries the dump's outcome as an int payload; a negative
// one fails the dump.
static bool NlParseDumpDone(const nlmsghdr *hdr, NlResult &res)
{
    if (hdr->nlmsg_len >= NLMSG_HDRLEN + sizeof(int)) {
        int err = 0;
        if (memcpy_s(&err, sizeof(err), NLMSG_DATA(hdr), sizeof(err)) != 0) {
            res.err = EPROTO;
            res.detail = "netlink done payload unreadable";
            return false;
        }
        if (err < 0) {
            res.err = -err;
            res.detail = "netlink dump ended with error";
            return false;
        }
    }
    return true;
}

// A dump NLMSG_ERROR with a nonzero errno fails the dump; the zero one is
// an ack and carries on.
static bool NlParseDumpError(const nlmsghdr *hdr, NlResult &res)
{
    if (hdr->nlmsg_len < NLMSG_HDRLEN + sizeof(nlmsgerr)) {
        res.err = EPROTO;
        res.detail = "netlink dump error without its payload";
        return false;
    }
    const nlmsgerr *err = static_cast<const nlmsgerr *>(NLMSG_DATA(hdr));
    if (err->error != 0) {
        res.err = -err->error;
        res.detail = "netlink dump refused msg type " +
            std::to_string(err->msg.nlmsg_type) + " seq " +
            std::to_string(err->msg.nlmsg_seq);
        return false;
    }
    return true;
}

static bool NlParseDumpReply(std::vector<uint8_t> &buf, bool &done,
    const std::vector<uint32_t> &requestSeqs,
    std::vector<std::vector<uint8_t>> &outData, NlResult &res)
{
    const nlmsghdr *hdr = reinterpret_cast<const nlmsghdr *>(buf.data());
    uint32_t left = static_cast<uint32_t>(buf.size());
    while (NLMSG_OK(hdr, left)) {
        if (!SeqWasRequested(requestSeqs, hdr->nlmsg_seq)) {
            res.err = EPROTO;
            res.detail = "netlink dump reply with a sequence we did not send";
            return false;
        }
        if ((hdr->nlmsg_flags & NLM_F_DUMP_INTR) != 0) {
            res.err = EAGAIN;
            res.detail = "netlink dump was interrupted";
            return false;
        }
        if (hdr->nlmsg_type == NLMSG_DONE) {
            if (!NlParseDumpDone(hdr, res)) {
                return false;
            }
            done = true;
            return true;
        }
        if (hdr->nlmsg_type == NLMSG_ERROR) {
            if (!NlParseDumpError(hdr, res)) {
                return false;
            }
        } else if (hdr->nlmsg_type != NLMSG_NOOP) {
            const uint8_t *begin = reinterpret_cast<const uint8_t *>(hdr);
            outData.emplace_back(begin, begin + hdr->nlmsg_len);
        }
        hdr = NLMSG_NEXT(hdr, left);
    }
    return true;
}

// ---- shared message blocks & reply parsing ----
static bool ParseIpv4(const std::string &dotted, uint32_t &out)
{
    struct in_addr addr = {};
    if (inet_pton(AF_INET, dotted.c_str(), &addr) != 1) {
        return false;
    }
    out = addr.s_addr;  // network byte order
    return true;
}

static NlResult RunOneAck(NlBuilder &builder)
{
    NlSocket sock;
    if (!sock.Open(NETLINK_ROUTE)) {
        NlResult res;
        res.err = errno;
        res.detail = "netlink route socket unavailable";
        return res;
    }
    NlResult res;
    sock.RoundTrip(builder.Take(), 1, nullptr, 0, res);
    return res;
}

static void AppendLinkUpMsg(NlBuilder &builder, uint32_t ifindex)
{
    builder.NewMsg(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK);
    ifinfomsg *ifi = builder.PutStruct<ifinfomsg>();
    ifi->ifi_index = static_cast<int>(ifindex);
    ifi->ifi_flags = IFF_UP;
    ifi->ifi_change = IFF_UP;
    builder.FinishMsg();
}

static void AppendAddrMsg(NlBuilder &builder, uint32_t ifindex, uint32_t addr, uint8_t prefixLen)
{
    builder.NewMsg(RTM_NEWADDR, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE);
    ifaddrmsg *ifa = builder.PutStruct<ifaddrmsg>();
    ifa->ifa_family = AF_INET;
    ifa->ifa_prefixlen = prefixLen;
    ifa->ifa_scope = RT_SCOPE_UNIVERSE;
    ifa->ifa_index = ifindex;
    builder.PutAttr(IFA_LOCAL, &addr, IPV4_LEN);
    builder.PutAttr(IFA_ADDRESS, &addr, IPV4_LEN);
    builder.FinishMsg();
}

static void AppendDefaultRouteMsg(NlBuilder &builder, uint32_t gateway, uint32_t oif)
{
    builder.NewMsg(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE);
    rtmsg *rtm = builder.PutStruct<rtmsg>();
    rtm->rtm_family = AF_INET;
    rtm->rtm_dst_len = 0;  // default
    rtm->rtm_table = RT_TABLE_MAIN;
    rtm->rtm_protocol = RTPROT_BOOT;
    rtm->rtm_scope = RT_SCOPE_UNIVERSE;
    rtm->rtm_type = RTN_UNICAST;
    builder.PutAttr(RTA_GATEWAY, &gateway, IPV4_LEN);
    builder.PutAttrU32(RTA_OIF, oif);
    builder.FinishMsg();
}

static void AppendNeighborMsg(NlBuilder &builder, uint32_t ifindex, uint32_t addr,
    const NlMacAddress &mac)
{
    builder.NewMsg(RTM_NEWNEIGH, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE);
    ndmsg *ndm = builder.PutStruct<ndmsg>();
    ndm->ndm_family = AF_INET;
    ndm->ndm_ifindex = static_cast<int>(ifindex);
    ndm->ndm_state = NUD_PERMANENT;
    builder.PutAttr(NDA_DST, &addr, IPV4_LEN);
    builder.PutAttr(NDA_LLADDR, mac.data(), static_cast<size_t>(mac.size()));
    builder.FinishMsg();
}

static void AppendRuleMsg(NlBuilder &builder, const NlRuleV4 &rule, bool add)
{
    uint16_t flags = NLM_F_REQUEST | NLM_F_ACK;
    if (add) {
        flags |= NLM_F_CREATE | NLM_F_EXCL;
    }
    builder.NewMsg(add ? RTM_NEWRULE : RTM_DELRULE, flags);
    fib_rule_hdr *fh = builder.PutStruct<fib_rule_hdr>();
    fh->family = AF_INET;
    fh->dst_len = rule.dstLen;
    fh->src_len = rule.srcLen;
    fh->tos = rule.tos;
    fh->table = static_cast<unsigned char>(rule.table);
    fh->action = FR_ACT_TO_TBL;
    fh->flags = rule.flags;
    builder.PutAttrU32(FRA_PRIORITY, rule.priority);
    builder.PutAttrU32(FRA_TABLE, rule.table);
    if (rule.protocol != 0) {
        builder.PutAttrU8(FRA_IP_PROTO, rule.protocol);
    }
    if (rule.sport != 0) {
        // fib_rule_port_range carries host byte order (unlike the netfilter
        // port fields, which are network order): the kernel's fib rule
        // matching compares these values against the host-order ports it
        // derives from the packet.
        fib_rule_port_range range = {};
        range.start = rule.sport;
        range.end = rule.sportEnd == 0 ? rule.sport : rule.sportEnd;
        builder.PutAttr(FRA_SPORT_RANGE, &range, sizeof(range));
    }
    if (rule.dport != 0 || rule.dportEnd != 0) {
        fib_rule_port_range range = {};
        range.start = rule.dport;
        range.end = rule.dportEnd == 0 ? rule.dport : rule.dportEnd;
        builder.PutAttr(FRA_DPORT_RANGE, &range, sizeof(range));
    }
    if (!rule.iif.empty()) {
        builder.PutAttrStrZ(FRA_IIFNAME, rule.iif.c_str());
    }
    if (rule.dstLen != 0) {
        const uint32_t dst = htonl(rule.dst);
        builder.PutAttr(FRA_DST, &dst, IPV4_LEN);
    }
    if (rule.srcLen != 0) {
        const uint32_t src = htonl(rule.src);
        builder.PutAttr(FRA_SRC, &src, IPV4_LEN);
    }
    builder.FinishMsg();
}

// One RTM_NEWLINK creates the pair with the host end up and moves the peer
// into the target netns (IFLA_NET_NS_FD). The peer blob carries no
// NLA_F_NESTED flag, as iproute2 sends it.
static void AppendVethCreateMsg(NlBuilder &builder, const std::string &hostName,
    const std::string &peerName, int peerNetnsFd)
{
    builder.NewMsg(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
    ifinfomsg *ifi = builder.PutStruct<ifinfomsg>();
    ifi->ifi_family = AF_UNSPEC;
    ifi->ifi_flags = IFF_UP;
    ifi->ifi_change = IFF_UP;
    builder.PutAttrStrZ(IFLA_IFNAME, hostName.c_str());
    const size_t linkInfo = builder.BeginBlob(IFLA_LINKINFO);
    builder.PutAttrStrZ(IFLA_INFO_KIND, "veth");
    const size_t infoData = builder.BeginBlob(IFLA_INFO_DATA);
    const size_t peer = builder.BeginBlob(IFLA_VETH_INFO_PEER_LOCAL);
    builder.PutStruct<ifinfomsg>()->ifi_family = AF_UNSPEC;
    builder.PutAttrU32(IFLA_NET_NS_FD, static_cast<uint32_t>(peerNetnsFd));
    builder.PutAttrStrZ(IFLA_IFNAME, peerName.c_str());
    builder.FinishNested(peer);
    builder.FinishNested(infoData);
    builder.FinishNested(linkInfo);
    builder.FinishMsg();
}

// A reply must carry its type-specific struct before NLMSG_DATA is cast to it.
static bool NlMsgHasPayload(const nlmsghdr *hdr, size_t structLen)
{
    return hdr->nlmsg_len >= NLMSG_HDRLEN + structLen;
}

// ---- the request/reply round trip (after the static helpers it drives) ----
bool NlSocket::RoundTrip(const std::vector<uint8_t> &buf, size_t expectAcks,
    std::vector<std::vector<uint8_t>> *outData, int deadlineMs, NlResult &res)
{
    res = NlResult{};
    if (fd_ < 0) {
        res.err = EBADF;
        res.detail = "netlink socket not open";
        return false;
    }
    if (buf.empty()) {
        res.err = EINVAL;
        res.detail = "netlink message build failed";
        return false;
    }
    if (!NlSendAll(fd_, buf, res)) {
        return false;
    }
    std::vector<uint32_t> requestSeqs;
    CollectRequestSeqs(buf, requestSeqs);
    const int deadline = (deadlineMs > 0) ? deadlineMs : DEFAULT_DEADLINE_MS;
    const auto endTime = std::chrono::steady_clock::now() + std::chrono::milliseconds(deadline);

    size_t acks = 0;
    std::vector<uint8_t> recvBuf(RECV_BUF_SIZE);
    while (acks < expectAcks) {
        if (!NlRecvOne(fd_, recvBuf, endTime, res)) {
            if (res.err != 0) {
                return false;
            }
            continue;  // EINTR: nothing received, wait again
        }
        if (!NlParseReply(recvBuf, acks, requestSeqs, outData, res)) {
            return false;
        }
        recvBuf.resize(RECV_BUF_SIZE);
    }
    return true;
}

bool NlSocket::Dump(const std::vector<uint8_t> &buf,
    std::vector<std::vector<uint8_t>> &outData, int deadlineMs, NlResult &res)
{
    res = NlResult{};
    if (fd_ < 0) {
        res.err = EBADF;
        res.detail = "netlink socket not open";
        return false;
    }
    if (buf.empty()) {
        res.err = EINVAL;
        res.detail = "netlink message build failed";
        return false;
    }
    if (!NlSendAll(fd_, buf, res)) {
        return false;
    }
    std::vector<uint32_t> requestSeqs;
    CollectRequestSeqs(buf, requestSeqs);
    const int deadline = (deadlineMs > 0) ? deadlineMs : DEFAULT_DEADLINE_MS;
    const auto endTime = std::chrono::steady_clock::now() + std::chrono::milliseconds(deadline);
    std::vector<uint8_t> recvBuf(RECV_BUF_SIZE);
    bool done = false;
    while (!done) {
        recvBuf.resize(RECV_BUF_SIZE);
        if (!NlRecvOne(fd_, recvBuf, endTime, res)) {
            if (res.err != 0) {
                return false;
            }
            continue;  // EINTR: nothing received, wait again
        }
        if (!NlParseDumpReply(recvBuf, done, requestSeqs, outData, res)) {
            return false;
        }
    }
    return true;
}

// ---- rtnetlink operations (declaration order of sandbox_netlink.h) ----
NlResult NlCreateVeth(const std::string &hostName, const std::string &peerName, int peerNetnsFd)
{
    NlBuilder builder;
    AppendVethCreateMsg(builder, hostName, peerName, peerNetnsFd);

    NlSocket sock;
    if (!sock.Open(NETLINK_ROUTE)) {
        NlResult res;
        res.err = errno;
        res.detail = "netlink route socket unavailable";
        return res;
    }
    NlResult res;
    sock.RoundTrip(builder.Take(), 1, nullptr, 0, res);
    if (!res.Ok()) {
        res.detail = "veth create refused: " + res.detail;
    }
    return res;
}

NlResult NlConfigureHostInterface(uint32_t ifindex)
{
    NlBuilder builder;
    AppendLinkUpMsg(builder, ifindex);

    NlSocket sock;
    if (!sock.Open(NETLINK_ROUTE)) {
        NlResult res;
        res.err = errno;
        res.detail = "netlink route socket unavailable";
        return res;
    }
    NlResult res;
    sock.RoundTrip(builder.Take(), 1, nullptr, 0, res);
    if (!res.Ok()) {
        res.detail = "host interface up refused: " + res.detail;
    }
    return res;
}

namespace {
// A raw socket used for one ioctl and closed on every path (P2-1.4).
class ScopedRawFd {
public:
    explicit ScopedRawFd(int fd) : fd_(fd) {}
    ~ScopedRawFd()
    {
        if (fd_ >= 0) {
            close(fd_);
        }
    }
    ScopedRawFd(const ScopedRawFd &) = delete;
    ScopedRawFd &operator=(const ScopedRawFd &) = delete;

    int Get() const
    {
        return fd_;
    }

private:
    int fd_ = -1;
};
} // namespace

NlResult NlIfIndexByIoctl(const std::string &ifname, uint32_t &ifindex)
{
    ifindex = 0;
    const ScopedRawFd sock(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    if (sock.Get() < 0) {
        NlResult res;
        res.err = errno;
        res.detail = "index lookup socket unavailable";
        return res;
    }
    struct ifreq ifr = {};
    if (strncpy_s(ifr.ifr_name, sizeof(ifr.ifr_name), ifname.c_str(), strlen(ifname.c_str())) !=
        0) {
        NlResult res;
        res.err = EINVAL;
        res.detail = "interface name too long: " + ifname;
        return res;
    }
    if (ioctl(sock.Get(), SIOCGIFINDEX, &ifr) != 0) {
        NlResult res;
        res.err = errno;
        res.detail = "index lookup failed";
        return res;
    }
    ifindex = static_cast<uint32_t>(ifr.ifr_ifindex);
    return NlResult{};
}

NlResult NlGetInterfaceMac(const std::string &ifname, NlMacAddress &mac)
{
    mac.fill(0);
    const ScopedRawFd sock(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    if (sock.Get() < 0) {
        NlResult res;
        res.err = errno;
        res.detail = "mac lookup socket unavailable";
        return res;
    }
    struct ifreq ifr = {};
    if (strncpy_s(ifr.ifr_name, sizeof(ifr.ifr_name), ifname.c_str(), strlen(ifname.c_str())) !=
        0) {
        NlResult res;
        res.err = EINVAL;
        res.detail = "interface name too long: " + ifname;
        return res;
    }
    if (ioctl(sock.Get(), SIOCGIFHWADDR, &ifr) != 0) {
        NlResult res;
        res.err = errno;
        res.detail = "interface mac lookup failed";
        return res;
    }
    if (memcpy_s(mac.data(), mac.size(), ifr.ifr_hwaddr.sa_data, mac.size()) != 0) {
        NlResult res;
        res.err = EIO;
        res.detail = "interface mac copy failed";
        return res;
    }
    return NlResult{};
}

NlResult NlConfigureSandboxInterfaces(const NlSandboxInterfaceConfig &config)
{
    uint32_t addr = 0;
    if (!ParseIpv4(config.taskIp, addr)) {
        NlResult res;
        res.err = EINVAL;
        res.detail = "not an IPv4 address: " + config.taskIp;
        return res;
    }
    uint32_t gateway = 0;
    if (!ParseIpv4(config.gatewayIp, gateway)) {
        NlResult res;
        res.err = EINVAL;
        res.detail = "not an IPv4 address: " + config.gatewayIp;
        return res;
    }
    NlBuilder builder;
    AppendLinkUpMsg(builder, config.loIfIndex);
    AppendLinkUpMsg(builder, config.taskIfIndex);
    AppendAddrMsg(builder, config.taskIfIndex, addr, config.prefixLen);
    // Same datagram, in order: the permanent neighbour and default route resolve
    // against the /30 the address message just created.
    AppendNeighborMsg(builder, config.taskIfIndex, gateway, config.gatewayMac);
    AppendDefaultRouteMsg(builder, gateway, config.taskIfIndex);

    NlSocket sock;
    if (!sock.Open(NETLINK_ROUTE)) {
        NlResult res;
        res.err = errno;
        res.detail = "netlink route socket unavailable";
        return res;
    }
    NlResult res;
    sock.RoundTrip(builder.Take(), builder.MsgCount(), nullptr, 0, res);
    if (!res.Ok()) {
        res.detail = "sandbox interface setup refused: " + res.detail;
    }
    return res;
}

NlResult NlDeleteLinkByName(const std::string &ifname)
{
    NlBuilder builder;
    builder.NewMsg(RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK);
    builder.PutStruct<ifinfomsg>()->ifi_family = AF_UNSPEC;
    builder.PutAttrStrZ(IFLA_IFNAME, ifname.c_str());
    builder.FinishMsg();

    NlResult res = RunOneAck(builder);
    if (!res.Ok()) {
        if (res.err == ENODEV) {
            return NlResult{};  // already gone: idempotent success
        }
        res.detail = "link delete refused: " + res.detail;
    }
    return res;
}

NlResult NlAddNeighborV4(const std::string &ipDotted, const NlMacAddress &mac, uint32_t ifindex)
{
    uint32_t addr = 0;
    if (!ParseIpv4(ipDotted, addr)) {
        NlResult res;
        res.err = EINVAL;
        res.detail = "not an IPv4 address: " + ipDotted;
        return res;
    }
    NlBuilder builder;
    AppendNeighborMsg(builder, ifindex, addr, mac);
    NlResult res = RunOneAck(builder);
    if (!res.Ok()) {
        res.detail = "neighbour install refused: " + res.detail;
    }
    return res;
}

NlResult NlDelNeighborV4(const std::string &ipDotted, uint32_t ifindex)
{
    uint32_t addr = 0;
    if (!ParseIpv4(ipDotted, addr)) {
        NlResult res;
        res.err = EINVAL;
        res.detail = "not an IPv4 address: " + ipDotted;
        return res;
    }
    NlBuilder builder;
    builder.NewMsg(RTM_DELNEIGH, NLM_F_REQUEST | NLM_F_ACK);
    ndmsg *ndm = builder.PutStruct<ndmsg>();
    ndm->ndm_family = AF_INET;
    ndm->ndm_ifindex = static_cast<int>(ifindex);
    builder.PutAttr(NDA_DST, &addr, IPV4_LEN);
    builder.FinishMsg();

    NlResult res = RunOneAck(builder);
    if (!res.Ok()) {
        if (res.err == ENOENT || res.err == ESRCH || res.err == ENODEV) {
            return NlResult{};
        }
        res.detail = "neighbour delete refused: " + res.detail;
    }
    return res;
}

NlResult NlAddRuleV4(const NlRuleV4 &rule)
{
    NlBuilder builder;
    AppendRuleMsg(builder, rule, true);
    NlResult res = RunOneAck(builder);
    if (!res.Ok()) {
        res.detail = "fib rule install refused: " + res.detail;
    }
    return res;
}

NlResult NlDelRuleV4(const NlRuleV4 &rule)
{
    NlBuilder builder;
    AppendRuleMsg(builder, rule, false);
    NlResult res = RunOneAck(builder);
    if (!res.Ok()) {
        if (res.err == ENOENT || res.err == ESRCH) {
            return NlResult{};
        }
        res.detail = "fib rule delete refused: " + res.detail;
    }
    return res;
}

// One scalar fib-rule attribute's landing field in NlRuleV4.
struct RuleScalarField {
    void *field;
    size_t fieldLen;
    const char *what;
};

// Reads one scalar attribute into the field; an unreadable or wrong-sized
// attribute is EPROTO, so a malformed rule fails the parse instead of
// quietly reading as a default value.
static bool ReadRuleScalar(const void *payload, size_t len, const RuleScalarField &dst,
    NlResult &res)
{
    if (len < dst.fieldLen) {
        res.err = EPROTO;
        res.detail = std::string("fib rule ") + dst.what + " has an unexpected size";
        return false;
    }
    if (memcpy_s(dst.field, dst.fieldLen, payload, dst.fieldLen) != 0) {
        res.err = EPROTO;
        res.detail = std::string("fib rule ") + dst.what + " unreadable";
        return false;
    }
    return true;
}

// One fib_rule_port_range attribute (host byte order) into its field pair.
static bool ParseRulePortRange(const void *payload, size_t len, uint16_t &start,
    uint16_t &end, const char *what, NlResult &res)
{
    if (len < sizeof(fib_rule_port_range)) {
        res.err = EPROTO;
        res.detail = std::string("fib rule ") + what + " has an unexpected size";
        return false;
    }
    fib_rule_port_range range = {};
    if (memcpy_s(&range, sizeof(range), payload, sizeof(range)) != 0) {
        res.err = EPROTO;
        res.detail = std::string("fib rule ") + what + " unreadable";
        return false;
    }
    start = range.start;
    end = range.end;
    return true;
}

// Applies one fib-rule attribute; unknown types are ignored.
static bool ParseRuleAttr(uint16_t type, size_t len, const void *payload, NlRuleV4 &out,
    NlResult &res)
{
    if (type == FRA_PRIORITY) {
        return ReadRuleScalar(payload, len, {&out.priority, sizeof(out.priority), "priority"}, res);
    }
    if (type == FRA_TABLE) {
        return ReadRuleScalar(payload, len, {&out.table, sizeof(out.table), "table"}, res);
    }
    if (type == FRA_IP_PROTO) {
        return ReadRuleScalar(payload, len, {&out.protocol, sizeof(out.protocol), "protocol"}, res);
    }
    if (type == FRA_SPORT_RANGE) {
        return ParseRulePortRange(payload, len, out.sport, out.sportEnd, "source port range",
            res);
    }
    if (type == FRA_DPORT_RANGE) {
        return ParseRulePortRange(payload, len, out.dport, out.dportEnd, "destination port range",
            res);
    }
    if (type == FRA_DST) {
        uint32_t dst = 0;
        if (!ReadRuleScalar(payload, len, {&dst, sizeof(dst), "destination"}, res)) {
            return false;
        }
        out.dst = ntohl(dst);
        return true;
    }
    if (type == FRA_SRC) {
        uint32_t src = 0;
        if (!ReadRuleScalar(payload, len, {&src, sizeof(src), "source"}, res)) {
            return false;
        }
        out.src = ntohl(src);
        return true;
    }
    if (type == FRA_IIFNAME && len > 0) {
        const char *name = static_cast<const char *>(payload);
        out.iif.assign(name, strnlen(name, len));
    }
    return true;
}

static bool ParseRuleReply(const std::vector<uint8_t> &msg, NlRuleV4 &out, NlResult &res)
{
    const nlmsghdr *hdr = reinterpret_cast<const nlmsghdr *>(msg.data());
    if (!NlMsgHasPayload(hdr, sizeof(fib_rule_hdr))) {
        res.err = EPROTO;
        res.detail = "short fib rule reply";
        return false;
    }
    const fib_rule_hdr *fh = static_cast<const fib_rule_hdr *>(NLMSG_DATA(hdr));
    out = NlRuleV4{};
    out.family = fh->family;
    out.dstLen = fh->dst_len;
    out.srcLen = fh->src_len;
    out.tos = fh->tos;
    out.flags = fh->flags;
    out.action = fh->action;
    out.table = fh->table;
    NlAttrView attrs(reinterpret_cast<const uint8_t *>(NLMSG_DATA(hdr)) + sizeof(fib_rule_hdr),
        hdr->nlmsg_len - NLMSG_HDRLEN - sizeof(fib_rule_hdr));
    uint16_t type = 0;
    size_t len = 0;
    while (const void *payload = attrs.Next(type, len)) {
        if (!ParseRuleAttr(type, len, payload, out, res)) {
            return false;
        }
    }
    return true;
}

static bool ParseRouteInfo(const std::vector<uint8_t> &msg, NlRouteV4 &out, NlResult &res)
{
    const nlmsghdr *hdr = reinterpret_cast<const nlmsghdr *>(msg.data());
    if (!NlMsgHasPayload(hdr, sizeof(rtmsg))) {
        res.err = EPROTO;
        res.detail = "short route dump reply";
        return false;
    }
    const rtmsg *rtm = static_cast<const rtmsg *>(NLMSG_DATA(hdr));
    out = NlRouteV4{};
    out.family = rtm->rtm_family;
    out.dstLen = rtm->rtm_dst_len;
    out.protocol = rtm->rtm_protocol;
    out.scope = rtm->rtm_scope;
    out.type = rtm->rtm_type;
    out.table = rtm->rtm_table;
    NlAttrView attrs(reinterpret_cast<const uint8_t *>(NLMSG_DATA(hdr)) + sizeof(rtmsg),
        hdr->nlmsg_len - NLMSG_HDRLEN - sizeof(rtmsg));
    uint16_t type = 0;
    size_t len = 0;
    while (const void *payload = attrs.Next(type, len)) {
        if (type == RTA_DST && len >= IPV4_LEN) {
            uint32_t dst = 0;
            if (memcpy_s(&dst, sizeof(dst), payload, IPV4_LEN) != 0) {
                res.err = EPROTO;
                res.detail = "route destination unreadable";
                return false;
            }
            out.dst = ntohl(dst);
        } else if (type == RTA_OIF && len >= sizeof(uint32_t)) {
            if (memcpy_s(&out.oif, sizeof(out.oif), payload, sizeof(uint32_t)) != 0) {
                res.err = EPROTO;
                res.detail = "route oif unreadable";
                return false;
            }
        } else if (type == RTA_TABLE && len >= sizeof(uint32_t)) {
            if (memcpy_s(&out.table, sizeof(out.table), payload, sizeof(uint32_t)) != 0) {
                res.err = EPROTO;
                res.detail = "route table unreadable";
                return false;
            }
        }
    }
    return true;
}

NlResult NlListRulesV4(std::vector<NlRuleV4> &out)
{
    out.clear();
    NlBuilder builder;
    builder.NewMsg(RTM_GETRULE, NLM_F_REQUEST | NLM_F_DUMP);
    builder.PutStruct<fib_rule_hdr>()->family = AF_INET;
    builder.FinishMsg();

    NlSocket sock;
    if (!sock.Open(NETLINK_ROUTE)) {
        NlResult res;
        res.err = errno;
        res.detail = "netlink route socket unavailable";
        return res;
    }
    std::vector<std::vector<uint8_t>> replies;
    NlResult res;
    if (!sock.Dump(builder.Take(), replies, 0, res)) {
        return res;
    }
    for (const auto &msg : replies) {
        NlRuleV4 rule;
        if (!ParseRuleReply(msg, rule, res)) {
            return res;
        }
        out.push_back(rule);
    }
    return NlResult{};
}

NlResult NlListRoutesV4(std::vector<NlRouteV4> &out)
{
    out.clear();
    NlBuilder builder;
    builder.NewMsg(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP);
    rtmsg *rtm = builder.PutStruct<rtmsg>();
    rtm->rtm_family = AF_INET;
    rtm->rtm_table = RT_TABLE_UNSPEC;
    builder.FinishMsg();

    NlSocket sock;
    if (!sock.Open(NETLINK_ROUTE)) {
        NlResult res;
        res.err = errno;
        res.detail = "netlink route socket unavailable";
        return res;
    }
    std::vector<std::vector<uint8_t>> replies;
    NlResult res;
    if (!sock.Dump(builder.Take(), replies, 0, res)) {
        return res;
    }
    for (const auto &msg : replies) {
        NlRouteV4 route;
        if (!ParseRouteInfo(msg, route, res)) {
            return res;
        }
        out.push_back(route);
    }
    return NlResult{};
}

NlResult NlAddHostRouteV4(const std::string &dstIp, uint32_t oif, uint32_t table)
{
    uint32_t addr = 0;
    if (!ParseIpv4(dstIp, addr)) {
        NlResult res;
        res.err = EINVAL;
        res.detail = "not an IPv4 address: " + dstIp;
        return res;
    }
    NlBuilder builder;
    builder.NewMsg(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
    rtmsg *rtm = builder.PutStruct<rtmsg>();
    rtm->rtm_family = AF_INET;
    rtm->rtm_dst_len = SANDBOX_IPV4_ADDR_BITS;
    rtm->rtm_table = static_cast<unsigned char>(table);
    rtm->rtm_protocol = RTPROT_BOOT;
    rtm->rtm_scope = RT_SCOPE_LINK;
    rtm->rtm_type = RTN_UNICAST;
    builder.PutAttr(RTA_DST, &addr, IPV4_LEN);
    builder.PutAttrU32(RTA_OIF, oif);
    builder.PutAttrU32(RTA_TABLE, table);
    builder.FinishMsg();

    NlResult res = RunOneAck(builder);
    if (!res.Ok()) {
        res.detail = "host route install refused: " + res.detail;
    }
    return res;
}

NlResult NlDelHostRouteV4(const std::string &dstIp, uint32_t oif, uint32_t table)
{
    uint32_t addr = 0;
    if (!ParseIpv4(dstIp, addr)) {
        NlResult res;
        res.err = EINVAL;
        res.detail = "not an IPv4 address: " + dstIp;
        return res;
    }
    // Same key as the install, so only that route matches.
    NlBuilder builder;
    builder.NewMsg(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK);
    rtmsg *rtm = builder.PutStruct<rtmsg>();
    rtm->rtm_family = AF_INET;
    rtm->rtm_dst_len = SANDBOX_IPV4_ADDR_BITS;
    rtm->rtm_table = static_cast<unsigned char>(table);
    rtm->rtm_protocol = RTPROT_BOOT;
    rtm->rtm_type = RTN_UNICAST;
    builder.PutAttr(RTA_DST, &addr, IPV4_LEN);
    builder.PutAttrU32(RTA_OIF, oif);
    builder.PutAttrU32(RTA_TABLE, table);
    builder.FinishMsg();

    NlResult res = RunOneAck(builder);
    if (!res.Ok()) {
        if (res.err == ESRCH || res.err == ENOENT) {
            return NlResult{};  // already gone: idempotent success
        }
        res.detail = "host route delete refused: " + res.detail;
    }
    return res;
}

NlResult NlDelDefaultRouteV4(const std::string &gw)
{
    uint32_t addr = 0;
    if (!ParseIpv4(gw, addr)) {
        NlResult res;
        res.err = EINVAL;
        res.detail = "not an IPv4 address: " + gw;
        return res;
    }
    NlBuilder builder;
    builder.NewMsg(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK);
    rtmsg *rtm = builder.PutStruct<rtmsg>();
    rtm->rtm_family = AF_INET;
    rtm->rtm_dst_len = 0;
    rtm->rtm_table = RT_TABLE_MAIN;
    builder.PutAttr(RTA_GATEWAY, &addr, IPV4_LEN);
    builder.FinishMsg();

    NlResult res = RunOneAck(builder);
    if (!res.Ok()) {
        if (res.err == ESRCH || res.err == ENOENT) {
            return NlResult{};  // already gone: idempotent success
        }
        res.detail = "default route delete refused: " + res.detail;
    }
    return res;
}
} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS

