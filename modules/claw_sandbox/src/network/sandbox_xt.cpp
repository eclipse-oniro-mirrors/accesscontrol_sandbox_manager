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

#include "network/sandbox_xt.h"
#include "network/sandbox_xt_internal.h"

#include "network/sandbox_net.h"
#include "sandbox_log.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <thread>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/nf_nat.h>
#include <linux/netfilter_ipv4/ip_tables.h>
#include <linux/netfilter_ipv6/ip6_tables.h>

#include <securec.h>

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {
/*
 * The drainage install speaks the legacy xtables kernel ABI directly:
 * IPT_SO_GET_INFO / IPT_SO_GET_ENTRIES read the whole table,
 * IPT_SO_SET_REPLACE / IP6T_SO_SET_REPLACE commits a rewritten copy
 * atomically. Blob layout: built-in chains start at hook_entry[hook] with
 * the underflow entry as their policy; a user chain is an ERROR-target
 * head named by its errorname plus an unconditional RETURN tail; the table
 * ends in an ERROR entry named "ERROR"; a jump's positive verdict is the
 * ABSOLUTE byte offset of the target chain's first rule.
 */

// Caps on kernel-reported geometry: a corrupt answer must not become a huge allocation.
constexpr uint32_t MAX_TABLE_BYTES = 4 * 1024 * 1024;
// Netfilter hook order: PRE_ROUTING, LOCAL_IN, FORWARD, LOCAL_OUT, POST_ROUTING.
constexpr int HOOK_PREROUTING = 0;
constexpr int FILTER_HOOK_INPUT = 1;
constexpr int FILTER_HOOK_FORWARD = 2;
constexpr size_t REJECT_DATA_SIZE = 8;

constexpr uint8_t BITS_PER_BYTE = 8;
constexpr uint8_t IPPROTO_TCP_LOCAL = 6;
constexpr uint8_t IPPROTO_UDP_LOCAL = 17;
constexpr uint8_t IPPROTO_ICMPV6_LOCAL = 58;
// Passed through so the veth keeps resolving neighbours.
constexpr uint8_t ICMPV6_NEIGHBOUR_SOLICIT = 135;
constexpr uint8_t ICMPV6_NEIGHBOUR_ADVERT = 136;
constexpr uint8_t REJECT_ICMP_PORT_UNREACH = 3;
constexpr uint8_t REJECT_ICMPV6_ADM_PROHIBITED = 1;
// ::1, the IPv6 twin of the loopback proxy endpoint. No IPv6 proxy exists, so
// this pins nothing reachable; it keeps the v6 INPUT chain the same shape as
// the v4 one instead of passing v6 traffic the design never proxies.
constexpr uint8_t IPV6_LOOPBACK[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
constexpr uint8_t IPV6_PREFIX_MAX = 128;
constexpr size_t IPV6_ADDR_LEN = 16;

// The legacy xtables ABI this module speaks: DNAT is target revision 2
// with nf_nat_range2, and "-p udp --dport N" is the "udp" match revision 0
// with xt_udp.
constexpr uint8_t DNAT_TARGET_REV = 2;
constexpr size_t UDP_MATCH_REV = 0;
constexpr size_t TCP_MATCH_REV = 0;
// Upper bound of an xt_tcp/xt_udp source-port range matching any port.
constexpr uint16_t PORT_RANGE_MAX = 0xFFFF;
constexpr uint8_t IFACE_MASK_ALL_BITS = 0xFF;
constexpr uint8_t ICMPV6_CODE_ANY = 0xFF;
constexpr char XT_TABLE_FILTER[] = "filter";
constexpr char XT_FAMILY_V6[] = "v6";
constexpr char XT_FAMILY_V4[] = "v4";
constexpr char XT_TABLE_TAIL_NAME[] = "ERROR";
constexpr char XT_CHAIN_PREFIX[] = "sbx_";
constexpr char XT_CHAIN_NAT_SUFFIX[] = "_nat";
constexpr char XT_CHAIN_FWD_SUFFIX[] = "_fwd";
constexpr char XT_CHAIN_IN_SUFFIX[] = "_in";
constexpr char XT_TARGET_DNAT[] = "DNAT";
constexpr char XT_TARGET_REJECT[] = "REJECT";
constexpr char XT_MATCH_TCP[] = "tcp";
constexpr char XT_MATCH_UDP[] = "udp";
constexpr char XT_MATCH_ICMP6[] = "icmp6";

const char *FamilyName(bool v6)
{
    return v6 ? XT_FAMILY_V6 : XT_FAMILY_V4;
}
// ---- entry layout helpers (v4/v6 differ; every access goes through these) ----
static size_t OffNext(bool v6)
{
    return v6 ? offsetof(ip6t_entry, next_offset) : offsetof(ipt_entry, next_offset);
}

static size_t OffTarget(bool v6)
{
    return v6 ? offsetof(ip6t_entry, target_offset) : offsetof(ipt_entry, target_offset);
}

size_t EntryHeaderSize(bool v6)
{
    return v6 ? sizeof(ip6t_entry) : sizeof(ipt_entry);
}

// An unreadable field reads as 0, which the bounds checks reject.
static uint16_t EntryNext(const TableBlob &blob, size_t off)
{
    uint16_t next = 0;
    if (memcpy_s(&next, sizeof(next), blob.bytes.data() + off + OffNext(blob.v6),
        sizeof(next)) != 0) {
        return 0;
    }
    return next;
}

uint16_t BlobNext(const std::vector<uint8_t> &blob, bool v6, size_t off)
{
    uint16_t next = 0;
    if (memcpy_s(&next, sizeof(next), blob.data() + off + OffNext(v6), sizeof(next)) != 0) {
        return 0;
    }
    return next;
}

uint16_t BlobTargetOffset(const std::vector<uint8_t> &blob, bool v6, size_t off)
{
    uint16_t targetOff = 0;
    if (memcpy_s(&targetOff, sizeof(targetOff), blob.data() + off + OffTarget(v6),
        sizeof(targetOff)) != 0) {
        return 0;
    }
    return targetOff;
}

static uint16_t EntryTargetOffset(const TableBlob &blob, size_t off)
{
    uint16_t targetOff = 0;
    if (memcpy_s(&targetOff, sizeof(targetOff), blob.bytes.data() + off + OffTarget(blob.v6),
        sizeof(targetOff)) != 0) {
        return 0;
    }
    return targetOff;
}

// target_offset must leave room for a target header before the entry
// ends; every target dereference is gated on this.
static bool EntryTargetInBounds(const TableBlob &blob, size_t off, uint16_t next)
{
    const uint16_t targetOff = EntryTargetOffset(blob, off);
    return targetOff >= EntryHeaderSize(blob.v6) &&
        static_cast<size_t>(targetOff) + sizeof(xt_entry_target) <= next;
}

static std::string EntryTargetName(const TableBlob &blob, size_t off)
{
    const uint16_t targetOff = EntryTargetOffset(blob, off);
    const auto *target = reinterpret_cast<const xt_entry_target *>(blob.bytes.data() + off +
        targetOff);
    return std::string(target->u.user.name, strnlen(target->u.user.name,
        sizeof(target->u.user.name)));
}

// The chain name sits in the errorname field after the target's u.user header.
// The chain name is only readable when the whole ERROR target fits inside the
// entry: a truncated entry must yield an empty name, not a read past its end.
static std::string EntryErrorName(const TableBlob &blob, size_t off)
{
    const uint16_t targetOff = EntryTargetOffset(blob, off);
    const size_t nameOff = static_cast<size_t>(targetOff) + offsetof(xt_error_target,
        errorname);
    if (nameOff + XT_FUNCTION_MAXNAMELEN > EntryNext(blob, off)) {
        return {};
    }
    const char *name = reinterpret_cast<const char *>(blob.bytes.data() + off + nameOff);
    return std::string(name, strnlen(name, XT_FUNCTION_MAXNAMELEN));
}

// Both families' info structs carry the same fields.
template<typename Info>
static bool CopyInfoLayout(TableBlob &b, const Info &info, std::string &err)
{
    b.validHooks = info.valid_hooks;
    if (memcpy_s(b.hookEntry, sizeof(b.hookEntry), info.hook_entry, sizeof(b.hookEntry)) != 0 ||
        memcpy_s(b.underflow, sizeof(b.underflow), info.underflow, sizeof(b.underflow)) != 0) {
        err = "layout copy failed";
        return false;
    }
    b.numEntries = info.num_entries;
    b.size = info.size;
    return true;
}

static bool GetTableInfoV4(int fd, TableBlob &b, const char *table, std::string &err)
{
    ipt_getinfo info;
    if (memset_s(&info, sizeof(info), 0, sizeof(info)) != 0) {
        err = "getinfo zeroing failed";
        return false;
    }
    if (strncpy_s(info.name, sizeof(info.name), table, strlen(table)) != 0) {
        err = "table name too long";
        return false;
    }
    socklen_t sz = sizeof(info);
    if (getsockopt(fd, IPPROTO_IP, IPT_SO_GET_INFO, &info, &sz) != 0) {
        err = std::string("GET_INFO: ") + strerror(errno);
        return false;
    }
    return CopyInfoLayout(b, info, err);
}

static bool GetTableInfoV6(int fd, TableBlob &b, const char *table, std::string &err)
{
    ip6t_getinfo info;
    if (memset_s(&info, sizeof(info), 0, sizeof(info)) != 0) {
        err = "getinfo zeroing failed";
        return false;
    }
    if (strncpy_s(info.name, sizeof(info.name), table, strlen(table)) != 0) {
        err = "table name too long";
        return false;
    }
    socklen_t sz = sizeof(info);
    if (getsockopt(fd, IPPROTO_IPV6, IP6T_SO_GET_INFO, &info, &sz) != 0) {
        err = std::string("GET_INFO: ") + strerror(errno);
        return false;
    }
    return CopyInfoLayout(b, info, err);
}

static bool GetTableInfo(int fd, TableBlob &b, const char *table, bool v6, std::string &err)
{
    if (v6 ? !GetTableInfoV6(fd, b, table, err) : !GetTableInfoV4(fd, b, table, err)) {
        return false;
    }
    b.v6 = v6;
    return true;
}

bool GetTable(int fd, TableBlob &b, const char *table, bool v6, std::string &err)
{
    if (!GetTableInfo(fd, b, table, v6, err)) {
        return false;
    }
    if (b.size > MAX_TABLE_BYTES || b.numEntries > b.size / EntryHeaderSize(v6)) {
        err = "table geometry exceeds sanity caps";
        return false;
    }

    // ipt_get_entries has a flexible array member, so its layout is spelled out.
    b.bytes.assign(b.size, 0);
    if (b.size == 0) {
        return true;
    }
    struct GetEntriesHeader {
        char name[XT_TABLE_MAXNAMELEN];
        unsigned int size;
        uint32_t tailPad;
    };
    std::vector<uint8_t> req(sizeof(GetEntriesHeader) + b.size, 0);
    if (memcpy_s(req.data(), req.size(), table, strnlen(table, XT_TABLE_MAXNAMELEN - 1)) != 0) {
        err = "table name copy failed";
        return false;
    }
    const unsigned int szField = b.size;  // the kernel struct's field type
    if (memcpy_s(req.data() + XT_TABLE_MAXNAMELEN, sizeof(szField), &szField, sizeof(szField)) != 0) {
        err = "size field copy failed";
        return false;
    }
    socklen_t esz = static_cast<socklen_t>(req.size());
    if (getsockopt(fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP,
        v6 ? IP6T_SO_GET_ENTRIES : IPT_SO_GET_ENTRIES, req.data(), &esz) != 0) {
        err = std::string("GET_ENTRIES: ") + strerror(errno);
        return false;
    }
    if (memcpy_s(b.bytes.data(), b.bytes.size(), req.data() + sizeof(GetEntriesHeader),
        b.size) != 0) {
        err = "entries copy failed";
        return false;
    }
    return true;
}

// One past the chain's last rule: up to the next chain head, a malformed entry or the blob's end.
static size_t ChainBodyEnd(const TableBlob &blob, size_t off)
{
    const size_t hdr = EntryHeaderSize(blob.v6);
    size_t ruleOff = off + EntryNext(blob, off);
    size_t end = ruleOff;  // empty chain: head only
    while (ruleOff + hdr <= blob.bytes.size()) {
        const uint16_t ruleNext = EntryNext(blob, ruleOff);
        if (ruleNext < hdr || ruleOff + ruleNext > blob.bytes.size() ||
            !EntryTargetInBounds(blob, ruleOff, ruleNext)) {
            break;
        }
        if (EntryTargetName(blob, ruleOff) == IPT_ERROR_TARGET) {
            break;  // next chain head
        }
        end = ruleOff + ruleNext;
        ruleOff += ruleNext;
    }
    return end;
}

std::vector<ChainSpan> FindUserChains(const TableBlob &blob, std::string &err)
{
    std::vector<ChainSpan> spans;
    const size_t hdr = EntryHeaderSize(blob.v6);
    size_t off = 0;
    while (off + hdr <= blob.bytes.size()) {
        const uint16_t next = EntryNext(blob, off);
        if (next < hdr || off + next > blob.bytes.size() ||
            !EntryTargetInBounds(blob, off, next)) {
            err = "corrupt blob walk";
            return {};
        }
        if (EntryTargetName(blob, off) == IPT_ERROR_TARGET) {
            ChainSpan span;
            span.head = off;
            span.end = ChainBodyEnd(blob, off);
            spans.push_back(span);
        }
        off += next;
    }
    return spans;
}

// ---- entry construction ----
struct TargetDesc {
    bool standard = true;
    const char *name = "";
    uint8_t rev = 0;
    std::vector<uint8_t> data;
    int verdict = 0;
};

// extra: an optional match blob (e.g. icmpv6 type) appended after the header.
struct EntryMatch {
    std::string ifacePrefix;
    uint8_t proto = 0;
    const std::vector<uint8_t> *extra = nullptr;
    uint32_t dstAddr = 0;      // IPv4 host byte order
    uint8_t dstPrefixLen = 0;
    uint16_t dstPort = 0;      // single destination port; the xt_tcp matchinfo
                               // dpts range is derived from it below
    // 10.150.0.0/16 as the source pins the DNAT to the sandbox address pool:
    // a spoofed-source packet skips DNAT and lands in the INPUT/FORWARD
    // chains' catch-all REJECT instead of the proxy's path.
    uint32_t srcAddr = 0;      // IPv4 host byte order
    uint8_t srcPrefixLen = 0;
    // IPv6 destination, used instead of dstAddr when set. dstPrefixLen is the
    // prefix for whichever of the two is supplied.
    const uint8_t *dstAddrV6 = nullptr;  // 16 bytes, network byte order
};

static bool WriteIfaceMatch(std::vector<uint8_t> &out, bool v6, size_t start,
    const std::string &ifacePrefix, uint8_t proto)
{
    if (v6) {
        auto *entry = reinterpret_cast<ip6t_entry *>(out.data() + start);
        const size_t n = std::min(ifacePrefix.size(), sizeof(entry->ipv6.iniface) - 1);
        if (memcpy_s(entry->ipv6.iniface, sizeof(entry->ipv6.iniface), ifacePrefix.data(),
            n) != 0 ||
            memset_s(entry->ipv6.iniface_mask, sizeof(entry->ipv6.iniface_mask), IFACE_MASK_ALL_BITS, n) != 0) {
            return false;
        }
        entry->ipv6.proto = proto;
        if (proto != 0) {
            entry->ipv6.flags |= IP6T_F_PROTO;
        }
        return true;
    }
    auto *entry = reinterpret_cast<ipt_entry *>(out.data() + start);
    const size_t n = std::min(ifacePrefix.size(), sizeof(entry->ip.iniface) - 1);
    if (memcpy_s(entry->ip.iniface, sizeof(entry->ip.iniface), ifacePrefix.data(), n) != 0 ||
        memset_s(entry->ip.iniface_mask, sizeof(entry->ip.iniface_mask), IFACE_MASK_ALL_BITS, n) != 0) {
        return false;
    }
    entry->ip.proto = proto;
    return true;
}

static bool WriteIpv4DstMatch(std::vector<uint8_t> &out, bool v6, size_t start,
    uint32_t dstAddr, uint8_t dstPrefixLen)
{
    if (dstPrefixLen == 0) {
        return true;
    }
    if (v6 || dstPrefixLen > SANDBOX_IPV4_ADDR_BITS) {
        return false;
    }
    const uint32_t mask = (dstPrefixLen == SANDBOX_IPV4_ADDR_BITS) ? 0xFFFFFFFFu :
        (0xFFFFFFFFu << (SANDBOX_IPV4_ADDR_BITS - dstPrefixLen));
    auto *entry = reinterpret_cast<ipt_entry *>(out.data() + start);
    entry->ip.dst.s_addr = htonl(dstAddr & mask);
    entry->ip.dmsk.s_addr = htonl(mask);
    return true;
}

// The source-address twin of the destination match above.
static bool WriteIpv4SrcMatch(std::vector<uint8_t> &out, bool v6, size_t start,
    uint32_t srcAddr, uint8_t srcPrefixLen)
{
    if (srcPrefixLen == 0) {
        return true;
    }
    if (v6 || srcPrefixLen > SANDBOX_IPV4_ADDR_BITS) {
        return false;
    }
    const uint32_t mask = (srcPrefixLen == SANDBOX_IPV4_ADDR_BITS) ? 0xFFFFFFFFu :
        (0xFFFFFFFFu << (SANDBOX_IPV4_ADDR_BITS - srcPrefixLen));
    auto *entry = reinterpret_cast<ipt_entry *>(out.data() + start);
    entry->ip.src.s_addr = htonl(srcAddr & mask);
    entry->ip.smsk.s_addr = htonl(mask);
    return true;
}

// The IPv6 destination twin: addr is 16 bytes in network byte order, and the
// mask is all-ones over dstPrefixLen bits (all-ones for the /128 used today).
static bool WriteIpv6DstMatch(std::vector<uint8_t> &out, bool v6, size_t start,
    const uint8_t *addr, uint8_t prefixLen)
{
    if (addr == nullptr || prefixLen == 0) {
        return true;
    }
    if (!v6 || prefixLen > IPV6_PREFIX_MAX) {
        return false;
    }
    uint8_t mask[IPV6_ADDR_LEN] = {};
    const size_t wholeBytes = prefixLen / BITS_PER_BYTE;
    const uint8_t tailBits = static_cast<uint8_t>(prefixLen % BITS_PER_BYTE);
    if (memset_s(mask, sizeof(mask), 0xFF, wholeBytes) != 0) {
        return false;
    }
    if (tailBits != 0) {
        mask[wholeBytes] = static_cast<uint8_t>(0xFF << (BITS_PER_BYTE - tailBits));
    }
    auto *entry = reinterpret_cast<ip6t_entry *>(out.data() + start);
    return memcpy_s(&entry->ipv6.dst, sizeof(entry->ipv6.dst), addr, IPV6_ADDR_LEN) == 0 &&
        memcpy_s(&entry->ipv6.dmsk, sizeof(entry->ipv6.dmsk), mask, sizeof(mask)) == 0;
}

static std::vector<uint8_t> BuildL4PortMatch(uint8_t proto, uint16_t port)
{
    const bool tcp = proto == IPPROTO_TCP_LOCAL;
    if (!tcp && proto != IPPROTO_UDP_LOCAL) {
        return {};
    }
    const size_t dataSize = tcp ? sizeof(xt_tcp) : sizeof(xt_udp);
    std::vector<uint8_t> match(XtAlign(sizeof(xt_entry_match) + dataSize), 0);
    auto *matchHdr = reinterpret_cast<xt_entry_match *>(match.data());
    matchHdr->u.user.match_size = static_cast<uint16_t>(match.size());
    const char *name = tcp ? XT_MATCH_TCP : XT_MATCH_UDP;
    if (strncpy_s(matchHdr->u.user.name, sizeof(matchHdr->u.user.name), name,
        strlen(name)) != 0) {
        return {};
    }
    matchHdr->u.user.revision = tcp ? TCP_MATCH_REV : UDP_MATCH_REV;
    if (tcp) {
        auto *tcpInfo = reinterpret_cast<xt_tcp *>(match.data() + sizeof(xt_entry_match));
        tcpInfo->spts[0] = 0;
        tcpInfo->spts[1] = PORT_RANGE_MAX;
        tcpInfo->dpts[0] = port;
        tcpInfo->dpts[1] = port;
    } else {
        auto *udpInfo = reinterpret_cast<xt_udp *>(match.data() + sizeof(xt_entry_match));
        udpInfo->spts[0] = 0;
        udpInfo->spts[1] = PORT_RANGE_MAX;
        udpInfo->dpts[0] = port;
        udpInfo->dpts[1] = port;
    }
    return match;
}

static bool WriteTarget(std::vector<uint8_t> &out, const TargetDesc &tgt)
{
    const size_t tgtStart = out.size();
    if (tgt.standard) {
        out.resize(tgtStart + XtAlign(sizeof(xt_standard_target)), 0);
        auto *target = reinterpret_cast<xt_standard_target *>(out.data() + tgtStart);
        target->target.u.user.target_size = XtAlign(sizeof(xt_standard_target));
        target->verdict = tgt.verdict;
        return true;
    }
    if (tgt.data.empty()) {
        return false;
    }
    const size_t sz = XtAlign(sizeof(xt_entry_target) + tgt.data.size());
    out.resize(tgtStart + sz, 0);
    auto *target = reinterpret_cast<xt_entry_target *>(out.data() + tgtStart);
    target->u.user.target_size = static_cast<uint16_t>(sz);
    if (strncpy_s(target->u.user.name, sizeof(target->u.user.name), tgt.name,
        strlen(tgt.name)) != 0) {
        return false;
    }
    target->u.user.revision = tgt.rev;
    return memcpy_s(reinterpret_cast<uint8_t *>(target) + sizeof(xt_entry_target),
        sz - sizeof(xt_entry_target), tgt.data.data(), tgt.data.size()) == 0;
}

// False when any field write fails; the chain builders then drop the
// whole chain rather than commit a malformed entry.
static bool AppendEntry(std::vector<uint8_t> &out, bool v6, const EntryMatch &match,
    const TargetDesc &tgt)
{
    const size_t hdrSize = EntryHeaderSize(v6);
    const size_t start = out.size();
    out.resize(start + hdrSize, 0);
    if (!WriteIfaceMatch(out, v6, start, match.ifacePrefix, match.proto)) {
        return false;
    }
    const bool dstWritten = (match.dstAddrV6 != nullptr) ?
        WriteIpv6DstMatch(out, v6, start, match.dstAddrV6, match.dstPrefixLen) :
        WriteIpv4DstMatch(out, v6, start, match.dstAddr, match.dstPrefixLen);
    if (!dstWritten) {
        return false;
    }
    if (!WriteIpv4SrcMatch(out, v6, start, match.srcAddr, match.srcPrefixLen)) {
        return false;
    }
    if (match.dstPort != 0) {
        const std::vector<uint8_t> l4 = BuildL4PortMatch(match.proto, match.dstPort);
        if (l4.empty()) {
            return false;
        }
        out.insert(out.end(), l4.begin(), l4.end());
    }
    if (match.extra != nullptr) {
        out.insert(out.end(), match.extra->begin(), match.extra->end());
        while (out.size() % XT_ALIGNTO != 0) {
            out.push_back(0);
        }
    }
    const uint16_t targetOffset = static_cast<uint16_t>(out.size() - start);
    if (memcpy_s(out.data() + start + OffTarget(v6), sizeof(targetOffset), &targetOffset,
        sizeof(targetOffset)) != 0) {
        return false;
    }
    if (!WriteTarget(out, tgt)) {
        return false;
    }
    const uint16_t nextOffset = static_cast<uint16_t>(out.size() - start);
    return memcpy_s(out.data() + start + OffNext(v6), sizeof(nextOffset), &nextOffset,
        sizeof(nextOffset)) == 0;
}

// "-p icmpv6 --icmpv6-type N": the type in host byte order, any code.
static std::vector<uint8_t> BuildIcmpv6Match(uint8_t type)
{
    std::vector<uint8_t> match(XtAlign(sizeof(xt_entry_match) + sizeof(ip6t_icmp)), 0);
    auto *matchHdr = reinterpret_cast<xt_entry_match *>(match.data());
    matchHdr->u.user.match_size = static_cast<uint16_t>(match.size());
    if (strncpy_s(matchHdr->u.user.name, sizeof(matchHdr->u.user.name), XT_MATCH_ICMP6,
        strlen(XT_MATCH_ICMP6)) != 0) {
        return {};
    }
    auto *icmp = reinterpret_cast<ip6t_icmp *>(match.data() + sizeof(xt_entry_match));
    icmp->type = type;
    icmp->code[0] = 0;
    icmp->code[1] = ICMPV6_CODE_ANY;
    return match;
}

static TargetDesc BuildDnat(uint16_t port)
{
    TargetDesc target;
    target.standard = false;
    target.name = XT_TARGET_DNAT;
    target.rev = DNAT_TARGET_REV;
    target.data.assign(XtAlign(sizeof(nf_nat_range2)), 0);
    auto *range = reinterpret_cast<nf_nat_range2 *>(target.data.data());
    range->flags = NF_NAT_RANGE_MAP_IPS | NF_NAT_RANGE_PROTO_SPECIFIED;
    range->min_addr.ip = htonl(SANDBOX_LOOPBACK_V4);
    range->max_addr.ip = htonl(SANDBOX_LOOPBACK_V4);
    range->min_proto.all = htons(port);
    range->max_proto.all = htons(port);
    return target;
}

// v4 port-unreachable (3), v6 adm-prohibited (1).
static TargetDesc BuildReject(uint8_t with)
{
    TargetDesc target;
    target.standard = false;
    target.name = XT_TARGET_REJECT;
    target.data.assign(REJECT_DATA_SIZE, 0);
    target.data[0] = with;
    return target;
}

// A user chain's ERROR head entry: the errorname carries the chain name.
static bool AppendChainHead(std::vector<uint8_t> &out, bool v6, const std::string &chainName)
{
    TargetDesc head;
    head.standard = false;
    head.name = IPT_ERROR_TARGET;
    head.data.assign(XT_FUNCTION_MAXNAMELEN, 0);
    const std::string payload = chainName.substr(0, XT_FUNCTION_MAXNAMELEN - 1);
    if (memcpy_s(head.data.data(), head.data.size(), payload.c_str(), payload.size()) != 0) {
        return false;
    }
    return AppendEntry(out, v6, EntryMatch{}, head);
}

// ---- the chain: names, rules, assembly ----
static std::string NatChainName(const std::string &vethPrefix)
{
    return XT_CHAIN_PREFIX + vethPrefix + XT_CHAIN_NAT_SUFFIX;
}

static std::string FwdChainName(const std::string &vethPrefix)
{
    return XT_CHAIN_PREFIX + vethPrefix + XT_CHAIN_FWD_SUFFIX;
}

static std::string InChainName(const std::string &vethPrefix)
{
    return XT_CHAIN_PREFIX + vethPrefix + XT_CHAIN_IN_SUFFIX;
}

// The "-i <prefix>+" entry, with a placeholder verdict.
static std::vector<uint8_t> BuildJumpRule(bool v6, const std::string &vethPrefix)
{
    std::vector<uint8_t> jumpRule;
    TargetDesc jump;
    jump.standard = true;
    if (!AppendEntry(jumpRule, v6, {vethPrefix, 0, nullptr}, jump)) {
        jumpRule.clear();
    }
    return jumpRule;
}

// The icmpv6 NS/NA pass rules of the filter chain: matched, then RETURN.
static bool AppendIcmpv6PassRules(std::vector<uint8_t> &chain, bool v6, const std::string &vethPrefix)
{
    for (const uint8_t type : {ICMPV6_NEIGHBOUR_SOLICIT, ICMPV6_NEIGHBOUR_ADVERT}) {
        const std::vector<uint8_t> match = BuildIcmpv6Match(type);
        TargetDesc pass;
        pass.standard = true;
        pass.verdict = XT_RETURN;
        if (match.empty() || !AppendEntry(chain, v6, {vethPrefix, IPPROTO_ICMPV6_LOCAL, &match},
            pass)) {
            return false;
        }
    }
    return true;
}

// The filter FORWARD chain's REJECT rules: tcp, udp, then the catch-all.
static bool AppendRejectRules(std::vector<uint8_t> &chain, bool v6, const std::string &vethPrefix)
{
    const uint8_t rejectWith = v6 ? REJECT_ICMPV6_ADM_PROHIBITED : REJECT_ICMP_PORT_UNREACH;
    const uint8_t protos[] = {IPPROTO_TCP_LOCAL, IPPROTO_UDP_LOCAL, 0};
    for (const uint8_t proto : protos) {
        if (!AppendEntry(chain, v6, {vethPrefix, proto, nullptr}, BuildReject(rejectWith))) {
            return false;
        }
    }
    return true;
}

// The filter INPUT chain: only TCP/UDP addressed to the local proxy
// endpoint (127.0.0.1 for IPv4, ::1 for IPv6) passes; the rest falls
// through to the catch-all REJECT.
static bool BuildInputChainRules(std::vector<uint8_t> &chain, bool v6,
    const std::string &vethPrefix, uint16_t proxyPort)
{
    if (v6 && !AppendIcmpv6PassRules(chain, v6, vethPrefix)) {
        return false;
    }
    TargetDesc pass;
    pass.standard = true;
    pass.verdict = XT_RETURN;
    for (const uint8_t proto : {IPPROTO_TCP_LOCAL, IPPROTO_UDP_LOCAL}) {
        EntryMatch proxyPass;
        proxyPass.ifacePrefix = vethPrefix;
        proxyPass.proto = proto;
        proxyPass.dstPrefixLen = v6 ? IPV6_PREFIX_MAX : SANDBOX_LOOPBACK_PREFIX_LEN;
        proxyPass.dstPort = proxyPort;
        if (v6) {
            proxyPass.dstAddrV6 = IPV6_LOOPBACK;
        } else {
            proxyPass.dstAddr = SANDBOX_LOOPBACK_V4;
        }
        if (!AppendEntry(chain, v6, proxyPass, pass)) {
            return false;
        }
    }
    const uint8_t rejectWith = v6 ? REJECT_ICMPV6_ADM_PROHIBITED : REJECT_ICMP_PORT_UNREACH;
    return AppendEntry(chain, v6, {vethPrefix, 0, nullptr}, BuildReject(rejectWith));
}

static bool BuildNatRules(std::vector<uint8_t> &chain, bool v6, const XtDrainageSpec &spec)
{
    if (v6) {
        return false;
    }
    const TargetDesc dnat = BuildDnat(spec.proxyPort);
    // Both rules match the sandbox address pool as the source, so a
    // spoofed-source packet is not DNATed: it stays on the reject path.
    EntryMatch tcpMatch;
    tcpMatch.ifacePrefix = spec.vethPrefix;
    tcpMatch.proto = IPPROTO_TCP_LOCAL;
    tcpMatch.srcAddr = SANDBOX_NETWORK_V4;
    tcpMatch.srcPrefixLen = SANDBOX_NETWORK_PREFIX_LEN;
    if (!AppendEntry(chain, false, tcpMatch, dnat)) {
        return false;
    }
    EntryMatch udpMatch;
    udpMatch.ifacePrefix = spec.vethPrefix;
    udpMatch.proto = IPPROTO_UDP_LOCAL;
    udpMatch.srcAddr = SANDBOX_NETWORK_V4;
    udpMatch.srcPrefixLen = SANDBOX_NETWORK_PREFIX_LEN;
    udpMatch.dstAddr = spec.dstAddr;
    udpMatch.dstPrefixLen = spec.dstPrefixLen;
    udpMatch.dstPort = spec.proxyPort;
    return AppendEntry(chain, false, udpMatch, dnat);
}

static std::vector<uint8_t> BuildDrainageChain(bool v6, const XtDrainageSpec &spec,
    const std::string &chainName)
{
    const std::string &vethPrefix = spec.vethPrefix;
    std::vector<uint8_t> chain;
    if (!AppendChainHead(chain, v6, chainName)) {
        return {};
    }
    switch (spec.kind) {
        case XtRuleKind::FILTER_INPUT:
            if (!BuildInputChainRules(chain, v6, vethPrefix, spec.proxyPort)) {
                return {};
            }
            break;
        case XtRuleKind::FILTER_FORWARD_REJECT:
            if (v6 && !AppendIcmpv6PassRules(chain, v6, vethPrefix)) {
                return {};
            }
            if (!AppendRejectRules(chain, v6, vethPrefix)) {
                return {};
            }
            break;
        case XtRuleKind::NAT_DNAT:
            if (!BuildNatRules(chain, v6, spec)) {
                return {};
            }
            break;
        default:
            return {};
    }
    TargetDesc returnTarget;
    returnTarget.standard = true;
    returnTarget.verdict = XT_RETURN;
    if (!AppendEntry(chain, v6, EntryMatch{}, returnTarget)) {
        return {};
    }
    return chain;
}

struct RegionEdit {
    size_t from = 0;
    size_t to = 0;
    std::vector<uint8_t> replacement;
    bool isChain = false;
    bool isJump = false;
};

// standard is false for named targets and any non-standard shape.
struct VerdictRead {
    bool standard = false;
    int verdict = 0;
};

static VerdictRead ReadStandardVerdict(const std::vector<uint8_t> &blob, size_t off, uint16_t targetOff,
    uint16_t nextLen)
{
    VerdictRead read;
    // The verdict sits a full standard target deep; less room would read past the entry's end.
    if (static_cast<size_t>(targetOff) + XtAlign(sizeof(xt_standard_target)) > nextLen) {
        return read;  // no room for a standard target: not one
    }
    const auto *target = reinterpret_cast<const xt_entry_target *>(blob.data() + off +
        targetOff);
    read.standard = target->u.user.name[0] == '\0' &&
        target->u.user.target_size == XtAlign(sizeof(xt_standard_target));
    if (read.standard && memcpy_s(&read.verdict, sizeof(read.verdict),
        blob.data() + off + targetOff + offsetof(xt_standard_target, verdict),
        sizeof(read.verdict)) != 0) {
        read.standard = false;  // an unreadable verdict is no standard target
    }
    return read;
}

static bool PatchVerdictAt(std::vector<uint8_t> &blob, size_t off, uint16_t targetOff, size_t target)
{
    const int verdict = static_cast<int>(target);
    return memcpy_s(blob.data() + off + targetOff + offsetof(xt_standard_target, verdict),
        sizeof(verdict), &verdict, sizeof(verdict)) == 0;
}

struct RemapContext {
    bool haveChain = false;
    size_t chainHead = 0;
    size_t chainEnd = 0;
    size_t newFirstRule = 0;
    const std::vector<RegionEdit> *edits = nullptr;
};

// A verdict into the replaced region collapses to the new chain's first rule; any other shifts with the edits.
static size_t MapVerdictOffset(size_t old, const RemapContext &ctx)
{
    if (ctx.haveChain && old >= ctx.chainHead && old < ctx.chainEnd) {
        return ctx.newFirstRule;
    }
    size_t mapped = old;
    for (const auto &edit : *ctx.edits) {
        if (edit.from == edit.to) {
            if (old >= edit.from) {
                mapped += edit.replacement.size();
            }
        } else if (old >= edit.to) {
            mapped = static_cast<size_t>(static_cast<int64_t>(mapped) +
                static_cast<int64_t>(edit.replacement.size()) -
                static_cast<int64_t>(edit.to - edit.from));
        }
    }
    return mapped;
}

// Remaps one entry's positive standard verdict, if it carries one.
static bool RemapOneVerdict(std::vector<uint8_t> &out, bool v6, size_t off, const RemapContext &ctx)
{
    const uint16_t nextLen = BlobNext(out, v6, off);
    const uint16_t targetOff = BlobTargetOffset(out, v6, off);
    if (targetOff < EntryHeaderSize(v6) || targetOff >= nextLen) {
        return true;
    }
    const VerdictRead read = ReadStandardVerdict(out, off, targetOff, nextLen);
    if (!read.standard || read.verdict <= 0) {
        return true;
    }
    const size_t old = static_cast<size_t>(read.verdict);
    const size_t mapped = MapVerdictOffset(old, ctx);
    return mapped == old || PatchVerdictAt(out, off, targetOff, mapped);
}

// Remap every pre-existing positive verdict to the new offsets: a foreign
// jump that lands elsewhere after the edits is the kernel's ELOOP, and the
// whole commit is refused.
static bool RemapPositiveVerdicts(std::vector<uint8_t> &out, bool v6, const ChainLocation &loc,
    size_t newFirstRule, const std::vector<RegionEdit> &edits)
{
    RemapContext ctx;
    ctx.haveChain = loc.haveChain;
    ctx.chainHead = loc.chainHead;
    ctx.chainEnd = loc.chainEnd;
    ctx.newFirstRule = newFirstRule;
    ctx.edits = &edits;
    size_t off = 0;
    while (off + EntryHeaderSize(v6) <= out.size()) {
        const uint16_t nextLen = BlobNext(out, v6, off);
        if (nextLen < EntryHeaderSize(v6) || off + nextLen > out.size()) {
            SANDBOX_LOGE("XtAssembleMirror: remap walk hit malformed entry at %{public}zu", off);
            return false;
        }
        if (!RemapOneVerdict(out, v6, off, ctx)) {
            SANDBOX_LOGE("XtAssembleMirror: verdict write failed at %{public}zu", off);
            return false;
        }
        off += nextLen;
    }
    return true;
}

TableBlob MakeTableBlob(const std::vector<uint8_t> &blob, bool v6, const XtTableLayout &layout)
{
    TableBlob view;
    view.bytes = blob;
    view.v6 = v6;
    view.validHooks = layout.validHooks;
    if (memcpy_s(view.hookEntry, sizeof(view.hookEntry), layout.hookEntry,
        sizeof(view.hookEntry)) != 0 ||
        memcpy_s(view.underflow, sizeof(view.underflow), layout.underflow,
        sizeof(view.underflow)) != 0) {
        view.validHooks = 0;  // an unreadable layout fails the hook check
    }
    view.numEntries = layout.numEntries;
    return view;
}

// hook_entry/underflow index into the blob: a layout that disagrees with the entries is refused.
bool LayoutWithinTable(const TableBlob &b)
{
    const size_t hdr = EntryHeaderSize(b.v6);
    for (size_t hook = 0; hook < NUM_HOOKS; hook++) {
        if ((b.validHooks & (1u << hook)) == 0) {
            continue;
        }
        const size_t entry = b.hookEntry[hook];
        const size_t under = b.underflow[hook];
        if (entry + hdr > b.bytes.size() || under < entry || under + hdr > b.bytes.size()) {
            return false;
        }
        const uint16_t policyNext = EntryNext(b, under);  // bounded: under + hdr <= size above
        if (policyNext < hdr || under + policyNext > b.bytes.size()) {
            return false;
        }
    }
    return true;
}

void LocateChainAndSentinel(const TableBlob &blob, const std::vector<ChainSpan> &spans,
    const std::string &chainName, ChainLocation &loc)
{
    loc.haveChain = false;
    loc.chainHead = 0;
    loc.chainEnd = 0;
    loc.tailSentinel = blob.bytes.size();
    for (const auto &span : spans) {
        const std::string name = EntryErrorName(blob, span.head);
        if (name == chainName) {
            loc.haveChain = true;
            loc.chainHead = span.head;
            loc.chainEnd = span.end;
        } else if (name == XT_TABLE_TAIL_NAME) {
            loc.tailSentinel = span.head;
        }
    }
}

// Ours or foreign: a jump already reaching the chain means no fresh one is needed.
static bool HaveJumpIntoChain(const TableBlob &blob, int hook, size_t chainHead, size_t chainEnd)
{
    const size_t hookEntry = blob.hookEntry[hook];
    const size_t hookLimit = blob.underflow[hook] + EntryNext(blob, blob.underflow[hook]);
    size_t off = hookEntry;
    while (off + EntryHeaderSize(blob.v6) <= hookLimit) {
        const uint16_t next = EntryNext(blob, off);
        if (next < EntryHeaderSize(blob.v6) || off + next > blob.bytes.size() ||
            !EntryTargetInBounds(blob, off, next)) {
            return false;
        }
        const uint16_t targetOff = EntryTargetOffset(blob, off);
        const VerdictRead read = ReadStandardVerdict(blob.bytes, off, targetOff, next);
        if (read.standard && read.verdict > 0 && static_cast<size_t>(read.verdict) >= chainHead &&
            static_cast<size_t>(read.verdict) < chainEnd) {
            return true;
        }
        off += EntryNext(blob, off);
    }
    return false;
}

// Replace our chain's region (or append it before the sentinel); insert the
// jump at the hook entry head when missing, so no preceding foreign rule
// can divert the packet first.
static std::vector<RegionEdit> BuildRegionEdits(const TableBlob &blob, int hook,
    const ChainLocation &loc, const std::vector<uint8_t> &newChain,
    const std::vector<uint8_t> &jumpRule)
{
    std::vector<RegionEdit> edits;
    {
        RegionEdit chainEdit;
        if (loc.haveChain) {
            chainEdit.from = loc.chainHead;
            chainEdit.to = loc.chainEnd;
        } else {
            chainEdit.from = loc.tailSentinel;
            chainEdit.to = loc.tailSentinel;
        }
        chainEdit.replacement = newChain;
        chainEdit.isChain = true;
        edits.push_back(chainEdit);
    }
    if (!HaveJumpIntoChain(blob, hook, loc.chainHead, loc.chainEnd)) {
        RegionEdit jumpEdit;
        jumpEdit.from = blob.hookEntry[hook];
        jumpEdit.to = blob.hookEntry[hook];
        jumpEdit.replacement = jumpRule;
        jumpEdit.isJump = true;
        edits.push_back(jumpEdit);
    }
    return edits;
}

struct AssemblyOffsets {
    size_t newChainHeadOff = 0;
    size_t jumpRuleOff = 0;
    bool jumpRulePlaced = false;
};

static bool ApplyRegionEdits(const std::vector<uint8_t> &blob, const std::vector<RegionEdit> &edits,
    std::vector<uint8_t> &out, AssemblyOffsets &offs)
{
    int64_t total = static_cast<int64_t>(blob.size());
    for (const auto &edit : edits) {
        total += static_cast<int64_t>(edit.replacement.size()) -
            static_cast<int64_t>(edit.to - edit.from);
    }
    out.reserve(static_cast<size_t>(total));
    size_t cursor = 0;
    for (const auto &edit : edits) {
        if (edit.from < cursor || edit.from > blob.size() || edit.to > blob.size()) {
            SANDBOX_LOGE("XtAssembleMirror: internal overlap");
            return false;
        }
        out.insert(out.end(), blob.begin() + cursor, blob.begin() + edit.from);
        const size_t at = out.size();
        out.insert(out.end(), edit.replacement.begin(), edit.replacement.end());
        if (edit.isChain) {
            offs.newChainHeadOff = at;
        }
        if (edit.isJump && !offs.jumpRulePlaced) {
            offs.jumpRuleOff = at;
            offs.jumpRulePlaced = true;
        }
        cursor = edit.to;
    }
    out.insert(out.end(), blob.begin() + cursor, blob.end());
    return true;
}

// An insertion at the underflow pushes the policy entry back, one at the hook entry does not move it - hence the <=.
static void ShiftHookOffsets(const XtTableLayout &layout, const std::vector<RegionEdit> &edits,
    XtTableLayout &outLayout)
{
    for (size_t hook = 0; hook < NUM_HOOKS; hook++) {
        if ((layout.validHooks & (1u << hook)) == 0) {
            continue;
        }
        int64_t entryDelta = 0;
        int64_t underflowDelta = 0;
        for (const auto &edit : edits) {
            const int64_t delta = static_cast<int64_t>(edit.replacement.size()) -
                static_cast<int64_t>(edit.to - edit.from);
            if (edit.from < static_cast<size_t>(layout.hookEntry[hook])) {
                entryDelta += delta;
            }
            if (edit.from <= static_cast<size_t>(layout.underflow[hook])) {
                underflowDelta += delta;
            }
        }
        outLayout.hookEntry[hook] = static_cast<uint32_t>(
            static_cast<int64_t>(layout.hookEntry[hook]) + entryDelta);
        outLayout.underflow[hook] = static_cast<uint32_t>(
            static_cast<int64_t>(layout.underflow[hook]) + underflowDelta);
    }
}

static uint32_t CountBlobEntries(const std::vector<uint8_t> &blob, bool v6)
{
    uint32_t count = 0;
    size_t off = 0;
    while (off + EntryHeaderSize(v6) <= blob.size()) {
        const uint16_t nextLen = BlobNext(blob, v6, off);
        if (nextLen < EntryHeaderSize(v6) || off + nextLen > blob.size()) {
            break;  // a truncated tail entry is not countable
        }
        count++;
        off += nextLen;
    }
    return count;
}

struct AssemblyPlan {
    ChainLocation loc;
    std::vector<RegionEdit> edits;
};

static bool PlanAssembly(const TableBlob &tableBlob, int hook, const ChainContent &content,
    AssemblyPlan &plan)
{
    std::string err;
    const auto spans = FindUserChains(tableBlob, err);
    if (!err.empty()) {
        SANDBOX_LOGE("XtAssembleMirror: walk failed: %{public}s", err.c_str());
        return false;
    }
    LocateChainAndSentinel(tableBlob, spans, content.name, plan.loc);
    plan.edits = BuildRegionEdits(tableBlob, hook, plan.loc, content.chain, content.jump);
    std::sort(plan.edits.begin(), plan.edits.end(),
        [](const RegionEdit &a, const RegionEdit &b) { return a.from < b.from; });
    return true;
}

static size_t EntryIpSize(bool v6)
{
    return v6 ? offsetof(ip6t_entry, nfcache) : offsetof(ipt_entry, nfcache);
}

// Zeroes a standard target's verdict inside a fingerprint, so two jumps
// compare by their rule shape and not by their absolute verdict offsets.
static bool ZeroFingerprintVerdict(std::vector<uint8_t> &fp, size_t targetBase)
{
    const size_t verdictAt = targetBase + offsetof(xt_standard_target, verdict);
    if (verdictAt + sizeof(int) > fp.size()) {
        return false;
    }
    return memset_s(fp.data() + verdictAt, sizeof(int), 0, sizeof(int)) == 0;
}

static std::vector<uint8_t> FingerprintAt(const std::vector<uint8_t> &bytes, bool v6, size_t off,
    bool zeroStandardVerdict)
{
    const size_t hdr = EntryHeaderSize(v6);
    const uint16_t next = BlobNext(bytes, v6, off);
    const uint16_t targetOff = BlobTargetOffset(bytes, v6, off);
    if (next < hdr || targetOff < hdr || targetOff + sizeof(xt_entry_target) > next ||
        off + next > bytes.size()) {
        return {};
    }
    std::vector<uint8_t> fp;
    const size_t ipSize = EntryIpSize(v6);
    fp.insert(fp.end(), bytes.begin() + off, bytes.begin() + off + ipSize);
    // The internal header fields (target/next offsets, comefrom, counters) are
    // not part of the rule identity; matches and the target are.
    fp.insert(fp.end(), bytes.begin() + off + hdr, bytes.begin() + off + targetOff);
    const size_t targetBase = fp.size();
    fp.insert(fp.end(), bytes.begin() + off + targetOff, bytes.begin() + off + next);
    if (zeroStandardVerdict) {
        const auto *target = reinterpret_cast<const xt_entry_target *>(
            bytes.data() + off + targetOff);
        if (target->u.user.name[0] == '\0' &&
            target->u.user.target_size == XtAlign(sizeof(xt_standard_target)) &&
            !ZeroFingerprintVerdict(fp, targetBase)) {
            return {};
        }
    }
    return fp;
}

static std::vector<std::vector<uint8_t>> RegionFingerprints(const std::vector<uint8_t> &bytes,
    bool v6, size_t begin, size_t end, bool zeroStandardVerdict)
{
    std::vector<std::vector<uint8_t>> out;
    size_t off = begin;
    while (off < end) {
        const uint16_t next = BlobNext(bytes, v6, off);
        if (next < EntryHeaderSize(v6) || off + next > end) {
            return {};
        }
        std::vector<uint8_t> fp = FingerprintAt(bytes, v6, off, zeroStandardVerdict);
        if (fp.empty()) {
            return {};
        }
        out.push_back(std::move(fp));
        off += next;
    }
    return out;
}

// True when the existing chain body is not our own parameters; a walk
// failure counts as a conflict (fail closed).
static bool ChainParametersConflict(const TableBlob &tableBlob, const ChainLocation &loc,
    const ChainContent &content, bool &chainMatches)
{
    const auto actual = RegionFingerprints(tableBlob.bytes, tableBlob.v6, loc.chainHead,
        loc.chainEnd, false);
    const auto expected = RegionFingerprints(content.chain, tableBlob.v6, 0,
        content.chain.size(), false);
    if (actual.empty() || expected.empty()) {
        return true;
    }
    chainMatches = (actual == expected);
    if (!chainMatches) {
        SANDBOX_LOGE("XtInstallDrainage: %{public}s already exists with different parameters",
            content.name.c_str());
    }
    return !chainMatches;
}

// Looks for an existing jump into the chain; sets jumpMatches, and reports a
// jump with the wrong interface as a conflict.
static bool JumpParametersConflict(const TableBlob &tableBlob, const XtDrainageSpec &spec,
    const ChainLocation &loc, const ChainContent &content, bool &jumpMatches)
{
    const bool v6 = spec.v6;
    const size_t hookLimit = tableBlob.underflow[spec.hook] +
        EntryNext(tableBlob, tableBlob.underflow[spec.hook]);
    const auto expectedJump = FingerprintAt(content.jump, v6, 0, true);
    if (expectedJump.empty()) {
        return true;
    }
    for (size_t off = tableBlob.hookEntry[spec.hook];
        off + EntryHeaderSize(v6) <= hookLimit; off += EntryNext(tableBlob, off)) {
        const uint16_t next = EntryNext(tableBlob, off);
        if (next < EntryHeaderSize(v6) || off + next > tableBlob.bytes.size()) {
            return true;
        }
        const uint16_t targetOff = EntryTargetOffset(tableBlob, off);
        if (targetOff < EntryHeaderSize(v6) || targetOff + sizeof(xt_entry_target) > next) {
            continue;
        }
        const VerdictRead read = ReadStandardVerdict(tableBlob.bytes, off, targetOff, next);
        if (!read.standard || read.verdict <= 0 ||
            static_cast<size_t>(read.verdict) < loc.chainHead ||
            static_cast<size_t>(read.verdict) >= loc.chainEnd) {
            continue;
        }
        if (FingerprintAt(tableBlob.bytes, v6, off, true) != expectedJump) {
            SANDBOX_LOGE("XtInstallDrainage: %{public}s has a jump with different "
                "interface parameters", content.name.c_str());
            return true;
        }
        // The verdict is an absolute offset, stale the moment any external
        // writer edits the hook chain ahead of us. Only one still pointing
        // at the chain's first rule counts as a match; a stale one leaves
        // jumpMatches false so the assembly path remaps it.
        const uint16_t chainHeadNext = EntryNext(tableBlob, loc.chainHead);
        if (chainHeadNext < EntryHeaderSize(v6) ||
            static_cast<size_t>(read.verdict) != loc.chainHead + chainHeadNext) {
            continue;
        }
        jumpMatches = true;
    }
    return false;
}

bool ExistingRulesConflict(const TableBlob &tableBlob, const XtDrainageSpec &spec,
    const ChainContent &content, bool &chainMatches, bool &jumpMatches)
{
    std::string err;
    const auto spans = FindUserChains(tableBlob, err);
    if (!err.empty()) {
        return true;
    }
    ChainLocation loc;
    LocateChainAndSentinel(tableBlob, spans, content.name, loc);
    chainMatches = false;
    jumpMatches = false;
    if (!loc.haveChain) {
        return false;
    }
    if (ChainParametersConflict(tableBlob, loc, content, chainMatches)) {
        return true;
    }
    return JumpParametersConflict(tableBlob, spec, loc, content, jumpMatches);
}

// ---- exported mirror assembly (unit-testable, no sockets) ----
std::vector<XtChainSpan> XtFindUserChains(const std::vector<uint8_t> &blob, bool v6,
    std::string &err)
{
    // Bridge onto the internal walker: a TableBlob view without the
    // layout metadata (only bytes + family matter for the walk).
    TableBlob view;
    view.bytes = blob;
    view.v6 = v6;
    auto spans = FindUserChains(view, err);
    std::vector<XtChainSpan> chains;
    chains.reserve(spans.size());
    for (const auto &span : spans) {
        XtChainSpan chain;
        chain.head = span.head;
        chain.end = span.end;
        chains.push_back(chain);
    }
    return chains;
}

std::string XtChainName(const std::vector<uint8_t> &blob, bool v6, const XtChainSpan &span)
{
    TableBlob view;
    view.bytes = blob;
    view.v6 = v6;
    return EntryErrorName(view, span.head);
}

std::string ChainNameOf(const XtDrainageSpec &spec)
{
    switch (spec.kind) {
        case XtRuleKind::NAT_DNAT:
            return NatChainName(spec.vethPrefix);
        case XtRuleKind::FILTER_INPUT:
            return InChainName(spec.vethPrefix);
        case XtRuleKind::FILTER_FORWARD_REJECT:
            return FwdChainName(spec.vethPrefix);
        default:
            return std::string();
    }
}

const char *TableNameOf(const XtDrainageSpec &spec)
{
    switch (spec.kind) {
        case XtRuleKind::NAT_DNAT:
            return XT_TABLE_NAT;
        case XtRuleKind::FILTER_INPUT:
        case XtRuleKind::FILTER_FORWARD_REJECT:
            return XT_TABLE_FILTER;
        default:
            return "";
    }
}

static XtDrainageSpec MakeDrainageSpec(bool v6, XtRuleKind kind, int hook,
    const std::string &vethPrefix, uint16_t proxyPort)
{
    XtDrainageSpec spec;
    spec.v6 = v6;
    spec.kind = kind;
    spec.hook = hook;
    spec.vethPrefix = vethPrefix;
    spec.proxyPort = proxyPort;
    return spec;
}

void MakeDrainageSpecs(const std::string &vethPrefix, uint16_t proxyPort,
    XtDrainageSpec specs[DRAINAGE_TABLE_COUNT])
{
    XtDrainageSpec nat = MakeDrainageSpec(false, XtRuleKind::NAT_DNAT, HOOK_PREROUTING,
        vethPrefix, proxyPort);
    nat.dstAddr = SANDBOX_NETWORK_V4;
    nat.dstPrefixLen = SANDBOX_NETWORK_PREFIX_LEN;
    const XtDrainageSpec all[DRAINAGE_TABLE_COUNT] = {
        nat,
        MakeDrainageSpec(false, XtRuleKind::FILTER_FORWARD_REJECT, FILTER_HOOK_FORWARD,
            vethPrefix, 0),
        MakeDrainageSpec(false, XtRuleKind::FILTER_INPUT, FILTER_HOOK_INPUT,
            vethPrefix, proxyPort),
        MakeDrainageSpec(true, XtRuleKind::FILTER_FORWARD_REJECT, FILTER_HOOK_FORWARD,
            vethPrefix, 0),
        MakeDrainageSpec(true, XtRuleKind::FILTER_INPUT, FILTER_HOOK_INPUT,
            vethPrefix, proxyPort),
    };
    std::copy(all, all + DRAINAGE_TABLE_COUNT, specs);
}

bool BuildChainContent(const XtDrainageSpec &spec, ChainContent &content)
{
    content.name = ChainNameOf(spec);
    content.chain = BuildDrainageChain(spec.v6, spec, content.name);
    content.jump = BuildJumpRule(spec.v6, spec.vethPrefix);
    if (content.chain.empty() || content.jump.empty()) {
        SANDBOX_LOGE("XtAssembleMirror: chain or jump rule build failed");
        return false;
    }
    return true;
}

static bool RelocateVerdicts(std::vector<uint8_t> &out, bool v6, const AssemblyPlan &plan,
    const AssemblyOffsets &offs)
{
    const uint16_t headNext = BlobNext(out, v6, offs.newChainHeadOff);
    const size_t newFirstRule = offs.newChainHeadOff + headNext;
    if (!RemapPositiveVerdicts(out, v6, plan.loc, newFirstRule, plan.edits)) {
        return false;
    }
    return !offs.jumpRulePlaced || PatchVerdictAt(out, offs.jumpRuleOff,
        static_cast<uint16_t>(EntryHeaderSize(v6)), newFirstRule);
}

std::vector<uint8_t> XtAssembleMirror(const std::vector<uint8_t> &blob, const XtTableLayout &layout,
    const XtDrainageSpec &spec, XtTableLayout &outLayout)
{
    const bool v6 = spec.v6;
    const int hook = spec.hook;
    outLayout = layout;
    if (hook < 0 || static_cast<size_t>(hook) >= NUM_HOOKS ||
        (layout.validHooks & (1u << static_cast<unsigned>(hook))) == 0) {
        SANDBOX_LOGE("XtAssembleMirror: hook %{public}d absent from valid_hooks=%{public}u",
            hook, layout.validHooks);
        return {};
    }
    const TableBlob tableBlob = MakeTableBlob(blob, v6, layout);
    if (!LayoutWithinTable(tableBlob)) {
        SANDBOX_LOGE("XtAssembleMirror: layout exceeds table, hook=%{public}d", hook);
        return {};
    }
    ChainContent content;
    if (!BuildChainContent(spec, content)) {
        return {};
    }
    AssemblyPlan plan;
    if (!PlanAssembly(tableBlob, hook, content, plan)) {
        return {};
    }
    std::vector<uint8_t> out;
    AssemblyOffsets offs;
    if (!ApplyRegionEdits(blob, plan.edits, out, offs)) {
        return {};
    }
    if (!RelocateVerdicts(out, v6, plan, offs)) {
        return {};
    }
    ShiftHookOffsets(layout, plan.edits, outLayout);
    outLayout.numEntries = CountBlobEntries(out, v6);
    return out;
}

struct OffsetMap {
    std::vector<std::pair<size_t, size_t>> offsets;
};

struct RemoveRegion {
    size_t head = 0;
    size_t end = 0;
    size_t hookStart = 0;
    size_t hookLimit = 0;
};

static bool MapLookup(const OffsetMap &map, size_t old, size_t &mapped)
{
    for (const auto &entry : map.offsets) {
        if (entry.first == old) {
            mapped = entry.second;
            return true;
        }
    }
    return false;
}

static bool MapAtOrAfter(const OffsetMap &map, size_t old, size_t &mapped)
{
    for (const auto &entry : map.offsets) {
        if (entry.first >= old) {
            mapped = entry.second;
            return true;
        }
    }
    return false;
}

static bool VerdictIntoRegion(const std::vector<uint8_t> &blob, bool v6, size_t off, uint16_t next,
    const RemoveRegion &region)
{
    const uint16_t targetOff = BlobTargetOffset(blob, v6, off);
    if (targetOff < EntryHeaderSize(v6) || targetOff >= next) {
        return false;
    }
    const VerdictRead read = ReadStandardVerdict(blob, off, targetOff, next);
    return read.standard && read.verdict > 0 && static_cast<size_t>(read.verdict) >= region.head &&
        static_cast<size_t>(read.verdict) < region.end;
}

// True when the jump at off does not match the one this design installs.
static bool JumpDiffersFromOurs(const std::vector<uint8_t> &blob, bool v6, size_t off,
    const std::vector<uint8_t> &expectedJump)
{
    const std::vector<uint8_t> actual = FingerprintAt(blob, v6, off, true);
    return expectedJump.empty() || actual.empty() || actual != expectedJump;
}

static bool BuildOffsetMap(const TableBlob &table, const RemoveRegion &region,
    const std::string &chainName, const std::vector<uint8_t> &expectedJump, OffsetMap &map)
{
    const std::vector<uint8_t> &blob = table.bytes;
    const bool v6 = table.v6;
    size_t off = 0;
    size_t newOff = 0;
    while (off + EntryHeaderSize(v6) <= blob.size()) {
        const uint16_t next = BlobNext(blob, v6, off);
        if (next < EntryHeaderSize(v6) || off + next > blob.size()) {
            SANDBOX_LOGE("XtRemoveMirror: malformed entry at %{public}zu", off);
            return false;
        }
        const bool inRegion = off >= region.head && off < region.end;
        const bool into = !inRegion && VerdictIntoRegion(blob, v6, off, next, region);
        if (into && (off < region.hookStart || off >= region.hookLimit)) {
            SANDBOX_LOGE("XtRemoveMirror: rule at %{public}zu outside the hook still jumps "
                "into %{public}s", off, chainName.c_str());
            return false;
        }
        if (into && JumpDiffersFromOurs(blob, v6, off, expectedJump)) {
            SANDBOX_LOGE("XtRemoveMirror: rule at %{public}zu jumps into %{public}s "
                "with different interface parameters", off, chainName.c_str());
            return false;
        }
        if (!inRegion && !into) {
            map.offsets.emplace_back(off, newOff);
            newOff += next;
        }
        off += next;
    }
    if (off != blob.size()) {
        SANDBOX_LOGE("XtRemoveMirror: trailing bytes at %{public}zu", off);
        return false;
    }
    return true;
}

static bool CopyKeptEntries(const std::vector<uint8_t> &blob, bool v6, const OffsetMap &map,
    std::vector<uint8_t> &out)
{
    size_t total = 0;
    if (!map.offsets.empty()) {
        const auto &last = map.offsets.back();
        total = last.second + BlobNext(blob, v6, last.first);
    }
    out.assign(total, 0);
    for (const auto &entry : map.offsets) {
        const uint16_t next = BlobNext(blob, v6, entry.first);
        if (memcpy_s(out.data() + entry.second, next, blob.data() + entry.first, next) != 0) {
            return false;
        }
        const uint16_t targetOff = BlobTargetOffset(blob, v6, entry.first);
        const VerdictRead read = ReadStandardVerdict(blob, entry.first, targetOff, next);
        if (!read.standard || read.verdict <= 0) {
            continue;
        }
        size_t mapped = 0;
        if (!MapLookup(map, static_cast<size_t>(read.verdict), mapped)) {
            SANDBOX_LOGE("XtRemoveMirror: verdict %{public}d at %{public}zu points into a removed "
                "entry", read.verdict, entry.first);
            return false;
        }
        if (!PatchVerdictAt(out, entry.second, targetOff, mapped)) {
            return false;
        }
    }
    return true;
}

static bool MapHookOffsets(const XtTableLayout &layout, const OffsetMap &map, XtTableLayout &outLayout)
{
    for (size_t hook = 0; hook < NUM_HOOKS; hook++) {
        if ((layout.validHooks & (1u << hook)) == 0) {
            continue;
        }
        size_t hookEntry = 0;
        size_t underflow = 0;
        if (!MapAtOrAfter(map, layout.hookEntry[hook], hookEntry) ||
            !MapLookup(map, layout.underflow[hook], underflow)) {
            SANDBOX_LOGE("XtRemoveMirror: hook %{public}zu offsets do not survive", hook);
            return false;
        }
        outLayout.hookEntry[hook] = static_cast<uint32_t>(hookEntry);
        outLayout.underflow[hook] = static_cast<uint32_t>(underflow);
    }
    outLayout.numEntries = static_cast<uint32_t>(map.offsets.size());
    return true;
}

bool XtRemoveMirror(const std::vector<uint8_t> &blob, const XtTableLayout &layout,
    const XtDrainageSpec &spec, std::vector<uint8_t> &out, XtTableLayout &outLayout)
{
    const bool v6 = spec.v6;
    const int hook = spec.hook;
    outLayout = layout;
    out.clear();
    if (hook < 0 || static_cast<size_t>(hook) >= NUM_HOOKS ||
        (layout.validHooks & (1u << static_cast<unsigned>(hook))) == 0) {
        SANDBOX_LOGE("XtRemoveMirror: hook %{public}d absent from valid_hooks=%{public}u",
            hook, layout.validHooks);
        return false;
    }
    const TableBlob tableBlob = MakeTableBlob(blob, v6, layout);
    if (!LayoutWithinTable(tableBlob)) {
        SANDBOX_LOGE("XtRemoveMirror: layout exceeds table, hook=%{public}d", hook);
        return false;
    }
    std::string err;
    const auto spans = FindUserChains(tableBlob, err);
    if (!err.empty()) {
        SANDBOX_LOGE("XtRemoveMirror: walk failed: %{public}s", err.c_str());
        return false;
    }
    const std::string chainName = ChainNameOf(spec);
    ChainLocation loc;
    LocateChainAndSentinel(tableBlob, spans, chainName, loc);
    if (!loc.haveChain) {
        out = blob;
        return true;
    }
    const std::vector<uint8_t> expectedJump =
        FingerprintAt(BuildJumpRule(v6, spec.vethPrefix), v6, 0, true);
    if (expectedJump.empty()) {
        SANDBOX_LOGE("XtRemoveMirror: cannot fingerprint the expected jump for %{public}s",
            chainName.c_str());
        return false;
    }
    RemoveRegion region;
    region.head = loc.chainHead;
    region.end = loc.chainEnd;
    region.hookStart = tableBlob.hookEntry[hook];
    region.hookLimit = tableBlob.underflow[hook] + EntryNext(tableBlob, tableBlob.underflow[hook]);
    OffsetMap map;
    if (!BuildOffsetMap(tableBlob, region, chainName, expectedJump, map) ||
        !CopyKeptEntries(blob, v6, map, out) || !MapHookOffsets(layout, map, outLayout)) {
        out.clear();
        return false;
    }
    return true;
}

} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS
