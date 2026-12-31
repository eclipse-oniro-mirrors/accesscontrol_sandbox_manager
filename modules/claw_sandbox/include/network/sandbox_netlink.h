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

#ifndef CLAW_SANDBOX_NETLINK_H
#define CLAW_SANDBOX_NETLINK_H

#include "network/sandbox_net.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

using NlMacAddress = std::array<uint8_t, MAC_ADDR_LEN>;

// One netlink exchange's outcome: the kernel's errno plus a log line.
struct NlResult {
    int err = 0;
    std::string detail;
    bool Ok() const
    {
        return err == 0;
    }
};

// Initial capacity of a message builder; small requests grow as needed.
constexpr size_t NL_BUILDER_DEFAULT_RESERVE = 1024;

// A netlink datagram under construction: NewMsg/Put*/FinishMsg per message,
// Take() hands the bytes to NlSocket::RoundTrip.
class NlBuilder {
public:
    explicit NlBuilder(size_t reserve = NL_BUILDER_DEFAULT_RESERVE);

    void NewMsg(uint16_t type, uint16_t flags);

    // Append one fixed-size struct (ifinfomsg, rtmsg, ...) to the current
    // message; returns the writable copy in the buffer. The vector's bytes
    // carry no alignment promise, so the offset is aligned to alignof(T)
    // first (a no-op in practice: message offsets are already 4-aligned).
    template <typename T>
    T *PutStruct()
    {
        size_t off = buf_.size();
        const size_t alignedOff = (off + alignof(T) - 1) & ~(alignof(T) - 1);
        buf_.resize(alignedOff + sizeof(T));
        T *value = reinterpret_cast<T *>(buf_.data() + alignedOff);
        *value = T{};
        return value;
    }

    void PutAttr(uint16_t type, const void *data, size_t len);
    void PutAttrU32(uint16_t type, uint32_t value);
    void PutAttrU8(uint16_t type, uint8_t value);
    void PutAttrStrZ(uint16_t type, const char *str);

    // The returned anchor goes to the matching FinishNested.
    size_t BeginNested(uint16_t type);
    // Like BeginNested but without the NLA_F_NESTED flag, for attribute
    // layouts (the veth peer blob) whose reference producer does not set it.
    size_t BeginBlob(uint16_t type);
    void FinishNested(size_t anchor);

    void FinishMsg();

    // How many acks a round trip must await.
    size_t MsgCount() const
    {
        return msgCount_;
    }

    // An empty result means a PutAttr copy failed and the datagram must not
    // be sent; the round trip reports it as EINVAL.
    std::vector<uint8_t> &&Take();

private:
    std::vector<uint8_t> buf_;
    size_t msgStart_ = 0;
    size_t msgCount_ = 0;
    uint32_t seq_ = 1;
    bool msgOpen_ = false;
    bool failed_ = false;
};

// Walks a message's attribute stream; NLA_F_NESTED types compare by bare
// number.
class NlAttrView {
public:
    NlAttrView(const void *data, size_t len);

    // Next attribute in stream order; nullptr once exhausted.
    const void *Next(uint16_t &type, size_t &len);

private:
    const uint8_t *data_ = nullptr;
    size_t len_ = 0;
    size_t pos_ = 0;
};

// Raises CAP_NET_ADMIN/NET_RAW into the calling thread's effective set
// (capabilities are per thread). No-op when already there; false when not
// even permitted.
bool NlEnsureNetAdminCaps();

// Restores the effective set the calling thread had before its first
// NlEnsureNetAdminCaps raise, so the elevated window ends with the network
// work instead of the thread's lifetime. No-op when this thread never
// raised them.
void NlReleaseNetAdminCaps();

// Holds the calling thread's raised NET_ADMIN/NET_RAW window for a scope:
// every exit path releases, so an early return cannot extend it.
class NlCapGuard {
public:
    NlCapGuard() = default;
    ~NlCapGuard()
    {
        NlReleaseNetAdminCaps();
    }
    NlCapGuard(const NlCapGuard &) = delete;
    NlCapGuard &operator=(const NlCapGuard &) = delete;
};

// Bound to the netns current at Open(); the launcher switches netns, so
// sockets are short-lived.
class NlSocket {
public:
    NlSocket() = default;
    ~NlSocket();
    NlSocket(const NlSocket &) = delete;
    NlSocket &operator=(const NlSocket &) = delete;

    bool Open(int protocol);
    bool IsOpen() const
    {
        return fd_ >= 0;
    }
    void Close();

    // Sends the datagram and reads until expectAcks messages carrying
    // NLM_F_ACK are acknowledged; other replies land in outData. A negative
    // NLMSG_ERROR fails with that errno, and so does any reply whose
    // nlmsg_seq is not one the request datagram carried. No NLM_F_DUMP is
    // used here.
    bool RoundTrip(const std::vector<uint8_t> &buf, size_t expectAcks,
        std::vector<std::vector<uint8_t>> *outData, int deadlineMs, NlResult &res);

    // Sends one NLM_F_DUMP request and collects every reply message up to
    // NLMSG_DONE. A negative NLMSG_ERROR fails with that errno, and so does
    // any reply whose nlmsg_seq is not the request's.
    bool Dump(const std::vector<uint8_t> &buf, std::vector<std::vector<uint8_t>> &outData,
        int deadlineMs, NlResult &res);

private:
    int fd_ = -1;
};

// ---- rtnetlink operations (NETLINK_ROUTE) ----

// Creates the pair with the host end up and moves the peer into the netns
// behind peerNetnsFd, in one RTM_NEWLINK. A refused create leaves nothing
// behind: the kernel rolls the pair back.
NlResult NlCreateVeth(const std::string &hostName, const std::string &peerName, int peerNetnsFd);

// Brings the unnumbered host veth end up; no IPv4 address is assigned.
NlResult NlConfigureHostInterface(uint32_t ifindex);

// err=ENODEV when absent.
NlResult NlIfIndexByIoctl(const std::string &ifname, uint32_t &ifindex);

NlResult NlGetInterfaceMac(const std::string &ifname, NlMacAddress &mac);

// One datagram: lo up, task end up and addressed, the permanent neighbour
// for the virtual gateway, and the default route via that gateway.
// lo is ifindex 1 in every netns.
struct NlSandboxInterfaceConfig {
    uint32_t loIfIndex = 0;
    uint32_t taskIfIndex = 0;
    std::string taskIp;
    uint8_t prefixLen = 0;
    std::string gatewayIp;
    NlMacAddress gatewayMac = {};
};
NlResult NlConfigureSandboxInterfaces(const NlSandboxInterfaceConfig &config);

// A link that does not exist is success.
NlResult NlDeleteLinkByName(const std::string &ifname);

NlResult NlAddNeighborV4(const std::string &ipDotted, const NlMacAddress &mac, uint32_t ifindex);

// A neighbour that is not there is success.
NlResult NlDelNeighborV4(const std::string &ipDotted, uint32_t ifindex);

// EEXIST surfaces when the mark is already routed there.
NlResult NlAddHostRouteV4(const std::string &dstIp, uint32_t oif, uint32_t table);

// Undo of NlAddHostRouteV4; a route that is not there is success.
NlResult NlDelHostRouteV4(const std::string &dstIp, uint32_t oif, uint32_t table);

// The IPv4 fib-rule fields needed for global-resource conflict checks.
struct NlRuleV4 {
    uint8_t family = 0;
    uint8_t dstLen = 0;
    uint8_t srcLen = 0;
    uint8_t action = 0;
    uint8_t protocol = 0;
    uint8_t tos = 0;
    uint32_t flags = 0;  // fib_rule_hdr.flags (FIB_RULE_INVERT and friends)
    uint16_t sport = 0;
    uint16_t sportEnd = 0;
    uint16_t dport = 0;
    uint16_t dportEnd = 0;
    uint32_t priority = 0;
    uint32_t table = 0;
    uint32_t dst = 0;  // host byte order
    uint32_t src = 0;  // host byte order
    std::string iif;   // input interface name; empty matches any interface
};

struct NlRouteV4 {
    uint8_t family = 0;
    uint8_t dstLen = 0;
    uint8_t protocol = 0;
    uint8_t scope = 0;
    uint8_t type = 0;
    uint32_t table = 0;
    uint32_t dst = 0;  // host byte order
    uint32_t oif = 0;
};

NlResult NlListRulesV4(std::vector<NlRuleV4> &out);
NlResult NlListRoutesV4(std::vector<NlRouteV4> &out);

// Adds an IPv4 lookup rule. NLM_F_EXCL makes an existing rule surface as EEXIST.
NlResult NlAddRuleV4(const NlRuleV4 &rule);

// Undo of NlAddRuleV4; a rule that is not there is success.
NlResult NlDelRuleV4(const NlRuleV4 &rule);

NlResult NlDelDefaultRouteV4(const std::string &gw);

} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS

#endif // CLAW_SANDBOX_NETLINK_H
