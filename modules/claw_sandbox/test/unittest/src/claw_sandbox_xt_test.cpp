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

#include "claw_sandbox_xt_test.h"
#include "network/sandbox_xt.h"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <securec.h>

#include <arpa/inet.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter_ipv4/ip_tables.h>
#include <linux/netfilter_ipv6/ip6_tables.h>

using namespace testing::ext;

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

// Defined with the mirror tests below; declared here for ExpectV4ProxyPassRule.
uint8_t ProtoAt(const std::vector<uint8_t> &blob, size_t off);

namespace {
// The xtables entry alignment: that of struct _xt_align (a u64 member).
constexpr size_t XT_ALIGNTO_TEST = 8;

/*
 * The uapi XT_ALIGN macro expands through __ALIGN_KERNEL_MASK, which uses
 * the GNU C `typeof` extension - rejected by the strict C++ dialect of the
 * device toolchain. The production sandbox_xt.cpp carries the same
 * workaround (its XtAlign). The alignment it computes is that of struct
 * _xt_align (a u64 member), i.e. 8, matching XT_ALIGNTO_TEST above.
 * Same arithmetic, no extension.
 */
constexpr size_t XtAlign(size_t s)
{
    return (s + XT_ALIGNTO_TEST - 1) & ~(XT_ALIGNTO_TEST - 1);
}

/*
 * The mirror assembly tested against hand-built blobs that replicate the
 * kernel layout byte for byte (the same layout the live-kernel e2e
 * verified): built-in chains of one policy entry each, user chains as
 * ERROR head + rules + RETURN tail, a table-tail sentinel named "ERROR",
 * jump verdicts as absolute offsets.
 */

constexpr const char *TEST_PREFIX = "hzzzzzzz";
constexpr uint16_t TEST_PORT = 8080;
constexpr uint16_t TEST_PORT_ALT = 9090;
constexpr uint32_t TEST_SANDBOX_NETWORK_V4 = 0x0A960000u;  // 10.150.0.0
constexpr uint8_t TEST_SANDBOX_NETWORK_PREFIX_LEN = 16;

// The netfilter hook order the layouts index: PRE_ROUTING, LOCAL_IN,
// FORWARD, LOCAL_OUT, POST_ROUTING.
constexpr int HOOK_PRE_ROUTING = 0;
constexpr int HOOK_LOCAL_IN = 1;
constexpr int HOOK_FORWARD = 2;
constexpr int HOOK_LOCAL_OUT = 3;
constexpr int HOOK_POST_ROUTING = 4;

// Wire values the v6 filter chain pins: the icmpv6 protocol and the
// Neighbour Solicit / Advert types passed through.
constexpr uint16_t IPPROTO_ICMPV6_TEST = 58;
constexpr uint8_t ICMPV6_TYPE_NS = 135;
constexpr uint8_t ICMPV6_TYPE_NA = 136;
// The L4 protocols the INPUT proxy-pass rules admit.
constexpr uint8_t IPPROTO_TCP_TEST = 6;
constexpr uint8_t IPPROTO_UDP_TEST = 17;
// The xt_tcp/xt_udp matchinfo layout: the destination-port range follows
// the two-u16 source-port range.
constexpr size_t L4_MATCH_DPTS_OFF = 4;
constexpr size_t L4_MATCH_DPTS_END_OFF = 6;
// Rules per chain shape: three filter REJECTs and two proxied protocol rules
// (the two icmpv6 passes are the NS/NA pair XtAssembleMirror007 walks).
constexpr size_t FILTER_REJECTS = 3;
constexpr size_t DNAT_RULES = 2;
constexpr size_t DNAT_TARGET_SIZE = 80;
constexpr uint8_t DNAT_REV = 2;
constexpr uint32_t DNAT_FLAGS = 3;
constexpr uint32_t DNAT_MIN_IP_OFF = 4;
constexpr uint32_t DNAT_MIN_PORT_OFF = 36;
constexpr uint32_t DNAT_MAX_PORT_OFF = 38;
// A target_offset far past any entry's bounds, and one inside the entry
// header itself: the two poison shapes of the corrupt-blob cases.
constexpr uint16_t POISON_TARGET_OFFSET = 0xFFF0;
constexpr uint16_t HEADER_INNER_OFFSET = 8;

constexpr int VERDICT_ACCEPT = -2;  // -(NF_ACCEPT)-1
constexpr int VERDICT_RETURN = -5;  // XT_RETURN

// The v4 sizes the assembly relies on, pinned against the kernel structs
// so a header layout change fails at compile time.
constexpr size_t V4_POLICY_SIZE = 152;      // ipt_entry + xt_standard_target, aligned
constexpr size_t V4_ERROR_SIZE = 176;       // ipt_entry + xt_error_target(64)
constexpr size_t V4_JUMP_SIZE = 152;        // policy-shaped entry with an iface match
static_assert(V4_POLICY_SIZE == sizeof(ipt_entry) + XtAlign(sizeof(xt_standard_target)),
    "v4 policy entry size must match the kernel layout");
static_assert(V4_ERROR_SIZE == sizeof(ipt_entry) + XtAlign(sizeof(xt_entry_target) + XT_FUNCTION_MAXNAMELEN),
    "v4 error entry size must match the kernel layout");

// Entry building blocks, mirroring the production builders minimally - a
// test that re-used the production builders wholesale could not pin the
// layout, so the pieces here are spelled out longhand.
static_assert(XT_ALIGNTO_TEST == 8, "the XtAlign helper above must stay in sync");

// The drainage spec one mirror call targets; the helper keeps the call
// sites' argument lists short.
XtDrainageSpec MakeSpec(bool v6, XtRuleKind kind, int hook, const std::string &prefix,
    uint16_t port = 0)
{
    XtDrainageSpec spec;
    spec.v6 = v6;
    spec.kind = kind;
    spec.hook = hook;
    spec.vethPrefix = prefix;
    spec.proxyPort = port;
    spec.dstAddr = TEST_SANDBOX_NETWORK_V4;
    spec.dstPrefixLen = TEST_SANDBOX_NETWORK_PREFIX_LEN;
    return spec;
}

void PutU16(std::vector<uint8_t> &blob, size_t at, uint16_t v)
{
    if (memcpy_s(blob.data() + at, sizeof(v), &v, sizeof(v)) != 0) {
        return;  // a field that cannot be written leaves the blob malformed
    }
}

size_t BeginEntry(std::vector<uint8_t> &blob)
{
    const size_t start = blob.size();
    blob.resize(start + sizeof(ipt_entry), 0);
    return start;
}

// Close an entry with a standard target carrying the given verdict.
void EndStandardEntry(std::vector<uint8_t> &blob, size_t start, int verdict,
    const std::string &ifacePrefix = "")
{
    if (!ifacePrefix.empty()) {
        const size_t n = std::min(ifacePrefix.size(), sizeof(static_cast<ipt_entry *>(nullptr)->ip.iniface) - 1);
        uint8_t *iface = blob.data() + start + offsetof(ipt_entry, ip) + offsetof(ipt_ip, iniface);
        uint8_t *mask = blob.data() + start + offsetof(ipt_entry, ip) + offsetof(ipt_ip, iniface_mask);
        if (memcpy_s(iface, n, ifacePrefix.data(), n) != 0 || memset_s(mask, n, 0xFF, n) != 0) {
            return;  // a field that cannot be written leaves the blob malformed
        }
    }
    const size_t targetOffset = blob.size() - start;
    PutU16(blob, start + offsetof(ipt_entry, target_offset),
        static_cast<uint16_t>(targetOffset));
    const size_t targetStart = blob.size();
    blob.resize(targetStart + XtAlign(sizeof(xt_standard_target)), 0);
    auto *t = reinterpret_cast<xt_standard_target *>(blob.data() + targetStart);
    t->target.u.user.target_size = XtAlign(sizeof(xt_standard_target));
    t->verdict = verdict;
    const size_t nextOffset = blob.size() - start;
    PutU16(blob, start + offsetof(ipt_entry, next_offset), static_cast<uint16_t>(nextOffset));
    while (blob.size() % XT_ALIGNTO_TEST != 0) {
        blob.push_back(0);
    }
}

// An ERROR-target entry (user chain head or tail sentinel); errorname
// rides after u.user per xt_error_target's layout.
void EndErrorEntry(std::vector<uint8_t> &blob, size_t start, const std::string &name)
{
    const size_t targetOffset = blob.size() - start;
    PutU16(blob, start + offsetof(ipt_entry, target_offset),
        static_cast<uint16_t>(targetOffset));
    const size_t targetStart = blob.size();
    blob.resize(targetStart + XtAlign(sizeof(xt_entry_target) + XT_FUNCTION_MAXNAMELEN), 0);
    auto *t = reinterpret_cast<xt_entry_target *>(blob.data() + targetStart);
    t->u.user.target_size = static_cast<uint16_t>(XtAlign(sizeof(xt_entry_target) +
        XT_FUNCTION_MAXNAMELEN));
    if (strncpy_s(t->u.user.name, sizeof(t->u.user.name), IPT_ERROR_TARGET,
        strlen(IPT_ERROR_TARGET)) != 0) {
        return;  // a field that cannot be written leaves the blob malformed
    }
    const size_t nameLen = std::min(name.size() + 1, static_cast<size_t>(XT_FUNCTION_MAXNAMELEN));
    if (memcpy_s(reinterpret_cast<uint8_t *>(t) + offsetof(xt_error_target, errorname),
        XT_FUNCTION_MAXNAMELEN, name.c_str(), nameLen) != 0) {
        return;  // a field that cannot be written leaves the blob malformed
    }
    const size_t nextOffset = blob.size() - start;
    PutU16(blob, start + offsetof(ipt_entry, next_offset), static_cast<uint16_t>(nextOffset));
    while (blob.size() % XT_ALIGNTO_TEST != 0) {
        blob.push_back(0);
    }
}

// The absolute verdict of the standard target at entry offset off.
int VerdictAt(const std::vector<uint8_t> &blob, size_t off)
{
    uint16_t targetOffset = 0;
    int verdict = 0;
    if (memcpy_s(&targetOffset, sizeof(targetOffset),
        blob.data() + off + offsetof(ipt_entry, target_offset), sizeof(targetOffset)) != 0 ||
        memcpy_s(&verdict, sizeof(verdict),
        blob.data() + off + targetOffset + offsetof(xt_standard_target, verdict),
        sizeof(verdict)) != 0) {
        return 0;  // an unreadable verdict reads as no verdict
    }
    return verdict;
}

// The target name of the entry at off ("" for standard targets).
std::string TargetNameAt(const std::vector<uint8_t> &blob, size_t off)
{
    uint16_t targetOffset = 0;
    if (memcpy_s(&targetOffset, sizeof(targetOffset),
        blob.data() + off + offsetof(ipt_entry, target_offset), sizeof(targetOffset)) != 0) {
        return "";  // an unreadable offset names no target
    }
    const auto *t = reinterpret_cast<const xt_entry_target *>(blob.data() + off + targetOffset);
    return std::string(t->u.user.name, strnlen(t->u.user.name, sizeof(t->u.user.name)));
}

// Walk to the next entry's offset (blob offsets are the assembly's own
// currency; a malformed blob walks to blob.size()).
size_t NextEntryAt(const std::vector<uint8_t> &blob, size_t off)
{
    uint16_t next = 0;
    if (memcpy_s(&next, sizeof(next), blob.data() + off + offsetof(ipt_entry, next_offset),
        sizeof(next)) != 0) {
        return blob.size();  // an unreadable next ends the walk
    }
    return off + next;
}

// Patch the standard verdict of the entry at off to the absolute offset
// target (a jump to it).
void PatchVerdict(std::vector<uint8_t> &blob, size_t off, size_t target)
{
    uint16_t toff = 0;
    if (memcpy_s(&toff, sizeof(toff), blob.data() + off + offsetof(ipt_entry, target_offset),
        sizeof(toff)) != 0) {
        return;  // the verdict stays unpatched: the assertion on it fails
    }
    const int verdict = static_cast<int>(target);
    if (memcpy_s(blob.data() + off + toff + offsetof(xt_standard_target, verdict),
        sizeof(verdict), &verdict, sizeof(verdict)) != 0) {
        return;  // the verdict stays unpatched: the assertion on it fails
    }
}

// One v4 INPUT proxy-pass rule: the protocol, a standard RETURN verdict,
// the loopback destination and mask, and the proxy port as the match's
// destination-port range.
void ExpectV4ProxyPassRule(const std::vector<uint8_t> &blob, size_t off, uint8_t proto)
{
    EXPECT_EQ(proto, ProtoAt(blob, off));
    EXPECT_EQ(std::string(""), TargetNameAt(blob, off));
    EXPECT_EQ(VERDICT_RETURN, VerdictAt(blob, off));
    const auto *entry = reinterpret_cast<const ipt_entry *>(blob.data() + off);
    EXPECT_EQ(htonl(0x7F000001u), entry->ip.dst.s_addr);
    EXPECT_EQ(htonl(0xFFFFFFFFu), entry->ip.dmsk.s_addr);
    const auto *match = reinterpret_cast<const xt_entry_match *>(
        blob.data() + off + sizeof(ipt_entry));
    EXPECT_EQ(std::string(proto == IPPROTO_TCP_TEST ? "tcp" : "udp"),
        std::string(match->u.user.name, strnlen(match->u.user.name,
            sizeof(match->u.user.name))));
    const uint8_t *matchData = reinterpret_cast<const uint8_t *>(match) + sizeof(xt_entry_match);
    uint16_t minPort = 0;
    uint16_t maxPort = 0;
    EXPECT_EQ(0, memcpy_s(&minPort, sizeof(minPort), matchData + L4_MATCH_DPTS_OFF,
        sizeof(minPort)));
    EXPECT_EQ(0, memcpy_s(&maxPort, sizeof(maxPort), matchData + L4_MATCH_DPTS_END_OFF,
        sizeof(maxPort)));
    EXPECT_EQ(TEST_PORT, minPort);
    EXPECT_EQ(TEST_PORT, maxPort);
}

// ---- v6 entry building blocks (ip6t_entry layout; the v4 ones above do
// not carry the ipv6 header shape) ----

size_t BeginEntry6(std::vector<uint8_t> &blob)
{
    const size_t start = blob.size();
    blob.resize(start + sizeof(ip6t_entry), 0);
    return start;
}

// Close a v6 entry with a standard target carrying the given verdict.
void EndStandardEntry6(std::vector<uint8_t> &blob, size_t start, int verdict,
    const std::string &ifacePrefix = "")
{
    if (!ifacePrefix.empty()) {
        const size_t n = std::min(ifacePrefix.size(),
            sizeof(static_cast<ip6t_entry *>(nullptr)->ipv6.iniface) - 1);
        uint8_t *iface = blob.data() + start + offsetof(ip6t_entry, ipv6) +
            offsetof(ip6t_ip6, iniface);
        uint8_t *mask = blob.data() + start + offsetof(ip6t_entry, ipv6) +
            offsetof(ip6t_ip6, iniface_mask);
        if (memcpy_s(iface, n, ifacePrefix.data(), n) != 0 || memset_s(mask, n, 0xFF, n) != 0) {
            return;  // a field that cannot be written leaves the blob malformed
        }
    }
    const size_t targetOffset = blob.size() - start;
    PutU16(blob, start + offsetof(ip6t_entry, target_offset),
        static_cast<uint16_t>(targetOffset));
    const size_t targetStart = blob.size();
    blob.resize(targetStart + XtAlign(sizeof(xt_standard_target)), 0);
    auto *t = reinterpret_cast<xt_standard_target *>(blob.data() + targetStart);
    t->target.u.user.target_size = XtAlign(sizeof(xt_standard_target));
    t->verdict = verdict;
    const size_t nextOffset = blob.size() - start;
    PutU16(blob, start + offsetof(ip6t_entry, next_offset), static_cast<uint16_t>(nextOffset));
    while (blob.size() % XT_ALIGNTO_TEST != 0) {
        blob.push_back(0);
    }
}

// A v6 ERROR-target entry (user chain head or tail sentinel).
void EndErrorEntry6(std::vector<uint8_t> &blob, size_t start, const std::string &name)
{
    const size_t targetOffset = blob.size() - start;
    PutU16(blob, start + offsetof(ip6t_entry, target_offset),
        static_cast<uint16_t>(targetOffset));
    const size_t targetStart = blob.size();
    blob.resize(targetStart + XtAlign(sizeof(xt_entry_target) + XT_FUNCTION_MAXNAMELEN), 0);
    auto *t = reinterpret_cast<xt_entry_target *>(blob.data() + targetStart);
    t->u.user.target_size = static_cast<uint16_t>(XtAlign(sizeof(xt_entry_target) +
        XT_FUNCTION_MAXNAMELEN));
    if (strncpy_s(t->u.user.name, sizeof(t->u.user.name), IPT_ERROR_TARGET,
        strlen(IPT_ERROR_TARGET)) != 0) {
        return;  // a field that cannot be written leaves the blob malformed
    }
    const size_t nameLen = std::min(name.size() + 1, static_cast<size_t>(XT_FUNCTION_MAXNAMELEN));
    if (memcpy_s(reinterpret_cast<uint8_t *>(t) + offsetof(xt_error_target, errorname),
        XT_FUNCTION_MAXNAMELEN, name.c_str(), nameLen) != 0) {
        return;  // a field that cannot be written leaves the blob malformed
    }
    const size_t nextOffset = blob.size() - start;
    PutU16(blob, start + offsetof(ip6t_entry, next_offset), static_cast<uint16_t>(nextOffset));
    while (blob.size() % XT_ALIGNTO_TEST != 0) {
        blob.push_back(0);
    }
}

// The absolute verdict of the v6 standard target at entry offset off.
int VerdictAt6(const std::vector<uint8_t> &blob, size_t off)
{
    uint16_t targetOffset = 0;
    int verdict = 0;
    if (memcpy_s(&targetOffset, sizeof(targetOffset),
        blob.data() + off + offsetof(ip6t_entry, target_offset), sizeof(targetOffset)) != 0 ||
        memcpy_s(&verdict, sizeof(verdict),
        blob.data() + off + targetOffset + offsetof(xt_standard_target, verdict),
        sizeof(verdict)) != 0) {
        return 0;  // an unreadable verdict reads as no verdict
    }
    return verdict;
}

// Patch the standard verdict of the v6 entry at off to the absolute offset
// target (a jump to it) - the ip6t_entry-offset twin of PatchVerdict.
void PatchVerdict6(std::vector<uint8_t> &blob, size_t off, size_t target)
{
    uint16_t toff = 0;
    if (memcpy_s(&toff, sizeof(toff), blob.data() + off + offsetof(ip6t_entry, target_offset),
        sizeof(toff)) != 0) {
        return;  // the verdict stays unpatched: the assertion on it fails
    }
    const int verdict = static_cast<int>(target);
    if (memcpy_s(blob.data() + off + toff + offsetof(xt_standard_target, verdict),
        sizeof(verdict), &verdict, sizeof(verdict)) != 0) {
        return;  // the verdict stays unpatched: the assertion on it fails
    }
}

// The target name of the v6 entry at off ("" for standard targets).
std::string TargetNameAt6(const std::vector<uint8_t> &blob, size_t off)
{
    uint16_t targetOffset = 0;
    if (memcpy_s(&targetOffset, sizeof(targetOffset),
        blob.data() + off + offsetof(ip6t_entry, target_offset), sizeof(targetOffset)) != 0) {
        return "";  // an unreadable offset names no target
    }
    const auto *t = reinterpret_cast<const xt_entry_target *>(blob.data() + off + targetOffset);
    return std::string(t->u.user.name, strnlen(t->u.user.name, sizeof(t->u.user.name)));
}

// Walk to the next v6 entry's offset.
size_t NextEntryAt6(const std::vector<uint8_t> &blob, size_t off)
{
    uint16_t next = 0;
    if (memcpy_s(&next, sizeof(next), blob.data() + off + offsetof(ip6t_entry, next_offset),
        sizeof(next)) != 0) {
        return blob.size();  // an unreadable next ends the walk
    }
    return off + next;
}

// The icmpv6 match of the v6 entry at off: its name (the match sits right
// after the v6 header) and its type byte.
std::string MatchNameAt6(const std::vector<uint8_t> &blob, size_t off)
{
    const auto *m = reinterpret_cast<const xt_entry_match *>(blob.data() + off +
        sizeof(ip6t_entry));
    return std::string(m->u.user.name, strnlen(m->u.user.name, sizeof(m->u.user.name)));
}

uint8_t FlagsAt6(const std::vector<uint8_t> &blob, size_t off)
{
    return blob[off + offsetof(ip6t_entry, ipv6) + offsetof(ip6t_ip6, flags)];
}

uint8_t MatchTypeAt6(const std::vector<uint8_t> &blob, size_t off)
{
    return blob[off + sizeof(ip6t_entry) + sizeof(xt_entry_match)];
}

// The v6 entry's upper-layer protocol number.
uint16_t ProtoAt6(const std::vector<uint8_t> &blob, size_t off)
{
    uint16_t proto = 0;
    if (memcpy_s(&proto, sizeof(proto),
        blob.data() + off + offsetof(ip6t_entry, ipv6) + offsetof(ip6t_ip6, proto),
        sizeof(proto)) != 0) {
        return 0;  // an unreadable proto reads as no protocol
    }
    return proto;
}

// The head offset of the named user chain, 0 when absent.
size_t FindChainHead(const std::vector<uint8_t> &blob, bool v6, const std::string &name)
{
    std::string err;
    const auto spans = XtFindUserChains(blob, v6, err);
    for (const auto &s : spans) {
        if (XtChainName(blob, v6, s) == name) {
            return s.head;
        }
    }
    return 0;
}

// The chain name of the user chain at head, or 0 when head is not a chain.
size_t FindChainEnd(const std::vector<uint8_t> &blob, bool v6, const std::string &name)
{
    std::string err;
    const auto spans = XtFindUserChains(blob, v6, err);
    for (const auto &s : spans) {
        if (XtChainName(blob, v6, s) == name) {
            return s.end;
        }
    }
    return 0;
}

// The byte offset of the chain's first rule (one entry past its head).
size_t ChainFirstRuleAt(const std::vector<uint8_t> &blob, bool v6, size_t head)
{
    return v6 ? NextEntryAt6(blob, head) : NextEntryAt(blob, head);
}

// How many positive verdicts point into [regionStart, regionEnd).
size_t CountVerdictsIntoRegion(const std::vector<uint8_t> &blob, size_t regionStart,
    size_t regionEnd)
{
    size_t count = 0;
    for (size_t off = 0; off + sizeof(ipt_entry) <= blob.size(); off = NextEntryAt(blob, off)) {
        if (TargetNameAt(blob, off).empty()) {
            const int v = VerdictAt(blob, off);
            if (v > 0 && static_cast<size_t>(v) >= regionStart &&
                static_cast<size_t>(v) < regionEnd) {
                count++;
            }
        }
    }
    return count;
}

// Entry count of a v4 blob by walking it - the number a layout's
// numEntries field carries.
unsigned CountV4Entries(const std::vector<uint8_t> &blob)
{
    unsigned count = 0;
    size_t off = 0;
    while (off + sizeof(ipt_entry) <= blob.size()) {
        count++;
        off = NextEntryAt(blob, off);
    }
    return count;
}

// Entry count of a v6 blob by walking it.
unsigned CountV6Entries(const std::vector<uint8_t> &blob)
{
    unsigned count = 0;
    size_t off = 0;
    while (off + sizeof(ip6t_entry) <= blob.size()) {
        count++;
        off = NextEntryAt6(blob, off);
    }
    return count;
}

/*
 * A minimal but structurally real v4 nat table: PREROUTING(h0) with one
 * extra rule, INPUT(h1), POSTROUTING(h3), OUTPUT(h4), one foreign user
 * chain ("oh_x") jumped to from the extra rule, and the tail sentinel -
 * the layout netmanager-style tables have.
 */
struct TestTable {
    std::vector<uint8_t> blob;
    XtTableLayout layout;
    size_t foreignChainHead = 0;   // the oh_x ERROR head
    size_t foreignFirstRule = 0;   // oh_x's first rule (the foreign jump target)
    size_t foreignJumpAt = 0;      // the PREROUTING rule jumping into oh_x
};

TestTable BuildForeignTable()
{
    TestTable t;
    // PREROUTING: policy first would be wrong - the hook entry is the
    // chain's first RULE; policy sits at underflow. One jump rule + policy:
    const size_t jump = BeginEntry(t.blob);
    EndStandardEntry(t.blob, jump, 0, "eth0");  // verdict patched below
    t.foreignJumpAt = jump;
    const size_t h0Policy = BeginEntry(t.blob);
    EndStandardEntry(t.blob, h0Policy, VERDICT_ACCEPT);
    // INPUT: policy only
    const size_t h1Policy = BeginEntry(t.blob);
    EndStandardEntry(t.blob, h1Policy, VERDICT_ACCEPT);
    // POSTROUTING(h3): policy only
    const size_t h3Policy = BeginEntry(t.blob);
    EndStandardEntry(t.blob, h3Policy, VERDICT_ACCEPT);
    // OUTPUT(h4): policy only
    const size_t h4Policy = BeginEntry(t.blob);
    EndStandardEntry(t.blob, h4Policy, VERDICT_ACCEPT);
    // foreign user chain oh_x: ERROR head + one rule + RETURN tail
    const size_t ohHead = BeginEntry(t.blob);
    EndErrorEntry(t.blob, ohHead, "oh_x");
    t.foreignChainHead = ohHead;
    const size_t ohRule = BeginEntry(t.blob);
    EndStandardEntry(t.blob, ohRule, VERDICT_RETURN);
    t.foreignFirstRule = ohRule;
    // tail sentinel
    const size_t sentinel = BeginEntry(t.blob);
    EndErrorEntry(t.blob, sentinel, "ERROR");

    // layout: PREROUTING's first rule is the jump; underflow is its policy.
    t.layout.validHooks = (1u << HOOK_PRE_ROUTING) | (1u << HOOK_LOCAL_IN) |
        (1u << HOOK_POST_ROUTING) | (1u << HOOK_LOCAL_OUT);
    t.layout.hookEntry[HOOK_PRE_ROUTING] = static_cast<unsigned>(jump);
    t.layout.underflow[HOOK_PRE_ROUTING] = static_cast<unsigned>(h0Policy);
    t.layout.hookEntry[HOOK_LOCAL_IN] = static_cast<unsigned>(h1Policy);
    t.layout.underflow[HOOK_LOCAL_IN] = static_cast<unsigned>(h1Policy);
    t.layout.hookEntry[HOOK_POST_ROUTING] = static_cast<unsigned>(h3Policy);
    t.layout.underflow[HOOK_POST_ROUTING] = static_cast<unsigned>(h3Policy);
    t.layout.hookEntry[HOOK_LOCAL_OUT] = static_cast<unsigned>(h4Policy);
    t.layout.underflow[HOOK_LOCAL_OUT] = static_cast<unsigned>(h4Policy);
    t.layout.numEntries = CountV4Entries(t.blob);

    // the foreign jump's verdict: absolute offset of oh_x's first rule
    PatchVerdict(t.blob, jump, ohRule);
    return t;
}

/*
 * A v4 nat table whose PREROUTING carries a jump INTO our own chain's
 * region (at its second rule, deeper than the first): the shape a foreign
 * module's reference into a chain we are about to replace produces.
 */
struct RegionTable {
    std::vector<uint8_t> blob;
    XtTableLayout layout;
    size_t regionJump = 0;  // the PREROUTING rule jumping into our region
    size_t ohJump = 0;      // the PREROUTING rule jumping into oh_x
};

RegionTable BuildRegionJumpTable()
{
    RegionTable t;
    const size_t ohJump = BeginEntry(t.blob);
    EndStandardEntry(t.blob, ohJump, 0, "eth0");      // verdict patched below
    const size_t regionJump = BeginEntry(t.blob);
    EndStandardEntry(t.blob, regionJump, 0, "eth1");  // verdict patched below
    const size_t policy = BeginEntry(t.blob);
    EndStandardEntry(t.blob, policy, VERDICT_ACCEPT);
    const size_t h1Policy = BeginEntry(t.blob);
    EndStandardEntry(t.blob, h1Policy, VERDICT_ACCEPT);
    const size_t h3Policy = BeginEntry(t.blob);
    EndStandardEntry(t.blob, h3Policy, VERDICT_ACCEPT);
    const size_t h4Policy = BeginEntry(t.blob);
    EndStandardEntry(t.blob, h4Policy, VERDICT_ACCEPT);
    const size_t ohHead = BeginEntry(t.blob);
    EndErrorEntry(t.blob, ohHead, "oh_x");
    const size_t ohRule = BeginEntry(t.blob);
    EndStandardEntry(t.blob, ohRule, VERDICT_RETURN);
    const size_t ourHead = BeginEntry(t.blob);
    EndErrorEntry(t.blob, ourHead, "sbx_hzzzzzzz_nat");
    const size_t dummy1 = BeginEntry(t.blob);
    EndStandardEntry(t.blob, dummy1, VERDICT_ACCEPT);
    const size_t dummy2 = BeginEntry(t.blob);
    EndStandardEntry(t.blob, dummy2, VERDICT_ACCEPT);  // the region jump's target
    const size_t ourTail = BeginEntry(t.blob);
    EndStandardEntry(t.blob, ourTail, VERDICT_RETURN);
    const size_t sentinel = BeginEntry(t.blob);
    EndErrorEntry(t.blob, sentinel, "ERROR");
    PatchVerdict(t.blob, ohJump, ohRule);
    PatchVerdict(t.blob, regionJump, dummy2);

    t.layout.validHooks = (1u << HOOK_PRE_ROUTING) | (1u << HOOK_LOCAL_IN) |
        (1u << HOOK_POST_ROUTING) | (1u << HOOK_LOCAL_OUT);
    t.layout.hookEntry[HOOK_PRE_ROUTING] = static_cast<unsigned>(ohJump);
    t.layout.underflow[HOOK_PRE_ROUTING] = static_cast<unsigned>(policy);
    t.layout.hookEntry[HOOK_LOCAL_IN] = static_cast<unsigned>(h1Policy);
    t.layout.underflow[HOOK_LOCAL_IN] = static_cast<unsigned>(h1Policy);
    t.layout.hookEntry[HOOK_POST_ROUTING] = static_cast<unsigned>(h3Policy);
    t.layout.underflow[HOOK_POST_ROUTING] = static_cast<unsigned>(h3Policy);
    t.layout.hookEntry[HOOK_LOCAL_OUT] = static_cast<unsigned>(h4Policy);
    t.layout.underflow[HOOK_LOCAL_OUT] = static_cast<unsigned>(h4Policy);
    t.layout.numEntries = CountV4Entries(t.blob);
    t.regionJump = regionJump;
    t.ohJump = ohJump;
    return t;
}

// A minimal v6 filter table: INPUT/FORWARD/OUTPUT policies + tail sentinel.
struct V6FilterTable {
    std::vector<uint8_t> blob;
    XtTableLayout layout;
};

V6FilterTable BuildV6FilterTable()
{
    V6FilterTable t;
    const size_t in = BeginEntry6(t.blob);
    EndStandardEntry6(t.blob, in, VERDICT_ACCEPT);
    const size_t fwd = BeginEntry6(t.blob);
    EndStandardEntry6(t.blob, fwd, VERDICT_ACCEPT);
    const size_t out = BeginEntry6(t.blob);
    EndStandardEntry6(t.blob, out, VERDICT_ACCEPT);
    const size_t sentinel = BeginEntry6(t.blob);
    EndErrorEntry6(t.blob, sentinel, "ERROR");

    t.layout.validHooks = (1u << HOOK_LOCAL_IN) | (1u << HOOK_FORWARD) |
        (1u << HOOK_LOCAL_OUT);
    t.layout.hookEntry[HOOK_LOCAL_IN] = static_cast<unsigned>(in);
    t.layout.underflow[HOOK_LOCAL_IN] = static_cast<unsigned>(in);
    t.layout.hookEntry[HOOK_FORWARD] = static_cast<unsigned>(fwd);
    t.layout.underflow[HOOK_FORWARD] = static_cast<unsigned>(fwd);
    t.layout.hookEntry[HOOK_LOCAL_OUT] = static_cast<unsigned>(out);
    t.layout.underflow[HOOK_LOCAL_OUT] = static_cast<unsigned>(out);
    t.layout.numEntries = CountV6Entries(t.blob);
    return t;
}
} // namespace

void ClawSandboxXtTest::SetUpTestCase() {}
void ClawSandboxXtTest::TearDownTestCase() {}
void ClawSandboxXtTest::SetUp() {}
void ClawSandboxXtTest::TearDown() {}

/**
 * @tc.name: XtFindUserChains001
 * @tc.desc: The walker finds every user chain by its ERROR head and the
 *           table-tail sentinel by name; spans cover head..body-end
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtFindUserChains001, TestSize.Level0)
{
    const TestTable t = BuildForeignTable();
    std::string err;
    auto spans = XtFindUserChains(t.blob, false, err);
    ASSERT_EQ(2u, spans.size());
    EXPECT_EQ(std::string("oh_x"), XtChainName(t.blob, false, spans[0]));
    EXPECT_EQ(t.foreignChainHead, spans[0].head);
    EXPECT_EQ(std::string("ERROR"), XtChainName(t.blob, false, spans[1]));
}

/**
 * @tc.name: XtFindUserChains002
 * @tc.desc: A corrupted walk (next_offset of 0) reports an error instead
 *           of looping or guessing
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtFindUserChains002, TestSize.Level0)
{
    TestTable t = BuildForeignTable();
    PutU16(t.blob, offsetof(ipt_entry, next_offset), 0);  // break the first entry
    std::string err;
    auto spans = XtFindUserChains(t.blob, false, err);
    EXPECT_TRUE(spans.empty());
    EXPECT_FALSE(err.empty());
}

/**
 * @tc.name: XtFindUserChains003
 * @tc.desc: A corrupted target_offset (pointing past its own entry) is
 *           rejected with an error, never dereferenced
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtFindUserChains003, TestSize.Level0)
{
    TestTable t = BuildForeignTable();
    // Poison the PREROUTING jump rule's target_offset: far out of its
    // entry's bounds while the next_offset stays well-formed.
    PutU16(t.blob, offsetof(ipt_entry, target_offset), POISON_TARGET_OFFSET);
    std::string err;
    const auto spans = XtFindUserChains(t.blob, false, err);
    EXPECT_TRUE(spans.empty());
    EXPECT_FALSE(err.empty());
}

/**
 * @tc.name: XtFindUserChains004
 * @tc.desc: A target_offset landing inside the entry header (before the
 *           header's own end) is rejected too - only offsets past the
 *           header with room for a target header are legal
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtFindUserChains004, TestSize.Level0)
{
    TestTable t = BuildForeignTable();
    PutU16(t.blob, offsetof(ipt_entry, target_offset), HEADER_INNER_OFFSET);
    std::string err;
    const auto spans = XtFindUserChains(t.blob, false, err);
    EXPECT_TRUE(spans.empty());
    EXPECT_FALSE(err.empty());
}

/**
 * @tc.name: XtAssembleMirror001
 * @tc.desc: First install on a foreign table: our chain is appended before
 *           the tail sentinel, the PREROUTING jump inserted at the chain
 *           head (the "-I ... 1" position, ahead of every foreign rule),
 *           and the jump's verdict is the ABSOLUTE offset of our chain's
 *           first rule
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtAssembleMirror001, TestSize.Level0)
{
    const TestTable t = BuildForeignTable();
    XtTableLayout outLayout;
    const std::vector<uint8_t> out = XtAssembleMirror(t.blob, t.layout,
        MakeSpec(false, XtRuleKind::NAT_DNAT, HOOK_PRE_ROUTING, TEST_PREFIX, TEST_PORT),
        outLayout);

    ASSERT_FALSE(out.empty());
    // our chain exists by name, and its first rule sits one entry past the head
    const size_t ourHead = FindChainHead(out, false, "sbx_hzzzzzzz_nat");
    ASSERT_NE(0u, ourHead);
    // Our jump sits at PREROUTING's hook entry itself (the chain head, the
    // "-I ... 1" position): the entry chain of hook 0 is
    // [our jump][foreign jump][policy]. Our jump carries the iface prefix
    // match and the absolute verdict of our chain's first rule.
    const size_t ourJump = outLayout.hookEntry[HOOK_PRE_ROUTING];
    const int jumpVerdict = VerdictAt(out, ourJump);
    ASSERT_GT(jumpVerdict, 0);
    EXPECT_EQ(ChainFirstRuleAt(out, false, ourHead), static_cast<size_t>(jumpVerdict));
    // the foreign jump follows ours, and the underflow (policy entry) after it
    const size_t foreignJump = NextEntryAt(out, ourJump);
    const size_t policy = NextEntryAt(out, foreignJump);
    EXPECT_EQ(VERDICT_ACCEPT, VerdictAt(out, policy));
}

/**
 * @tc.name: XtAssembleMirror002
 * @tc.desc: The FOREIGN jump (PREROUTING's "-i eth0 -j oh_x") is remapped
 *           across the insertion shift and still lands on oh_x's first
 *           rule
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtAssembleMirror002, TestSize.Level0)
{
    const TestTable t = BuildForeignTable();
    XtTableLayout outLayout;
    const std::vector<uint8_t> out = XtAssembleMirror(t.blob, t.layout,
        MakeSpec(false, XtRuleKind::NAT_DNAT, HOOK_PRE_ROUTING, TEST_PREFIX, TEST_PORT),
        outLayout);
    ASSERT_FALSE(out.empty());

    // oh_x's head is still in the blob (nothing of the foreign chain is
    // touched); its first rule sits exactly one entry after the head.
    const size_t ohHead = FindChainHead(out, false, "oh_x");
    ASSERT_NE(0u, ohHead);
    const size_t ohFirstRule = NextEntryAt(out, ohHead);

    // Our fresh jump sits at PREROUTING's hook entry itself (the "-I ... 1"
    // position); the foreign jump it pushed down is the entry after it.
    const size_t ourJump = outLayout.hookEntry[HOOK_PRE_ROUTING];
    const size_t foreignJump = NextEntryAt(out, ourJump);
    const int v = VerdictAt(out, foreignJump);
    ASSERT_GT(v, 0);
    EXPECT_EQ(ohFirstRule, static_cast<size_t>(v))
        << "foreign jump verdict must follow the shifted oh_x first rule";
    // and our fresh jump ahead of it points into our own chain's first
    // rule, by absolute offset
    const size_t ourHead = FindChainHead(out, false, "sbx_hzzzzzzz_nat");
    ASSERT_NE(0u, ourHead);
    const int ourVerdict = VerdictAt(out, ourJump);
    ASSERT_GT(ourVerdict, 0);
    EXPECT_EQ(ChainFirstRuleAt(out, false, ourHead), static_cast<size_t>(ourVerdict));
}

/**
 * @tc.name: XtAssembleMirror003
 * @tc.desc: Re-install (idempotency): assembling over our own previous
 *           output replaces the chain region instead of appending a
 *           second one, and the already-present jump is not duplicated
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtAssembleMirror003, TestSize.Level0)
{
    const TestTable t = BuildForeignTable();
    XtTableLayout midLayout;
    const std::vector<uint8_t> mid = XtAssembleMirror(t.blob, t.layout,
        MakeSpec(false, XtRuleKind::NAT_DNAT, HOOK_PRE_ROUTING, TEST_PREFIX, TEST_PORT),
        midLayout);
    ASSERT_FALSE(mid.empty());

    XtTableLayout outLayout;
    const std::vector<uint8_t> out = XtAssembleMirror(mid, midLayout,
        MakeSpec(false, XtRuleKind::NAT_DNAT, HOOK_PRE_ROUTING, TEST_PREFIX, TEST_PORT),
        outLayout);
    ASSERT_FALSE(out.empty());

    // the chain exists exactly once: replaced, not duplicated
    const size_t ours = FindChainHead(out, false, "sbx_hzzzzzzz_nat");
    ASSERT_NE(0u, ours);
    std::string err;
    const auto spans = XtFindUserChains(out, false, err);
    size_t count = 0;
    for (const auto &s : spans) {
        if (XtChainName(out, false, s) == "sbx_hzzzzzzz_nat") {
            count++;
        }
    }
    EXPECT_EQ(1u, count) << "the chain must be replaced, not duplicated";

    // the fresh jump was already present: exactly one positive verdict
    // points into our chain's body
    const size_t ourFirstRule = NextEntryAt(out, ours);
    const size_t ourEnd = FindChainEnd(out, false, "sbx_hzzzzzzz_nat");
    EXPECT_EQ(1u, CountVerdictsIntoRegion(out, ourFirstRule, ourEnd))
        << "the jump must exist exactly once";
}

/**
 * @tc.name: XtAssembleMirror004
 * @tc.desc: Hook offsets shift with the edits: the jump inserted before
 *           PREROUTING's policy moves the underflow by the jump entry's
 *           size, hooks after the insertion point move accordingly, and
 *           the entry count matches the assembled blob
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtAssembleMirror004, TestSize.Level0)
{
    const TestTable t = BuildForeignTable();
    XtTableLayout outLayout;
    const std::vector<uint8_t> out = XtAssembleMirror(t.blob, t.layout,
        MakeSpec(false, XtRuleKind::NAT_DNAT, HOOK_PRE_ROUTING, TEST_PREFIX, TEST_PORT),
        outLayout);
    ASSERT_FALSE(out.empty());

    // PREROUTING (hook 0) reads [our fresh jump][foreign jump][policy]: our
    // jump took the hook entry itself (the "-I ... 1" position), pushing the
    // foreign jump one entry down and the policy (underflow) by our jump's
    // size. Measure OUR jump at the head, not the foreign one - both happen
    // to be 152 bytes, so only measuring the right entry makes this
    // assertion discriminating.
    const size_t ourJump = outLayout.hookEntry[HOOK_PRE_ROUTING];
    const size_t jumpSize = NextEntryAt(out, ourJump) - ourJump;
    EXPECT_EQ(V4_JUMP_SIZE, jumpSize);
    // our fresh jump carries a positive verdict into our chain's first rule
    const size_t ourHead = FindChainHead(out, false, "sbx_hzzzzzzz_nat");
    ASSERT_NE(0u, ourHead);
    EXPECT_EQ(ChainFirstRuleAt(out, false, ourHead), static_cast<size_t>(VerdictAt(out, ourJump)));
    // the old PREROUTING policy offset + jump size = new underflow
    EXPECT_EQ(t.layout.underflow[HOOK_PRE_ROUTING] + V4_JUMP_SIZE,
        outLayout.underflow[HOOK_PRE_ROUTING]);
    // entries after the insertion shift by the same delta: INPUT(h1) sat
    // right after the old underflow, so its hook entry moves by jumpSize
    // plus the chain-append delta (the chain goes before the tail
    // sentinel, which is after INPUT - so INPUT only shifts by jumpSize)
    EXPECT_EQ(t.layout.hookEntry[HOOK_LOCAL_IN] + V4_JUMP_SIZE,
        outLayout.hookEntry[HOOK_LOCAL_IN]);

    // entry count: walk the assembled blob and compare
    EXPECT_EQ(CountV4Entries(out), outLayout.numEntries);
}

/**
 * @tc.name: XtAssembleMirror005
 * @tc.desc: The v4 filter chain carries exactly three REJECT rules (tcp, udp
 *           and the catch-all) ahead of its RETURN tail. The v6 filter shape
 *           is pinned by XtAssembleMirror007.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtAssembleMirror005, TestSize.Level0)
{
    // An empty v4 filter: three policies + tail sentinel.
    std::vector<uint8_t> blob;
    const size_t in = BeginEntry(blob);
    EndStandardEntry(blob, in, VERDICT_ACCEPT);
    const size_t fwd = BeginEntry(blob);
    EndStandardEntry(blob, fwd, VERDICT_ACCEPT);
    const size_t out = BeginEntry(blob);
    EndStandardEntry(blob, out, VERDICT_ACCEPT);
    const size_t sentinel = BeginEntry(blob);
    EndErrorEntry(blob, sentinel, "ERROR");
    // NOTE: EndStandardEntry/EndErrorEntry build v4 shapes, so this case
    // pins the v4 filter shape; the v6 shapes are pinned by
    // XtAssembleMirror007 and XtAssembleMirror008.
    XtTableLayout layout;
    layout.validHooks = (1u << HOOK_LOCAL_IN) | (1u << HOOK_FORWARD) |
        (1u << HOOK_LOCAL_OUT);
    layout.hookEntry[HOOK_LOCAL_IN] = static_cast<unsigned>(in);
    layout.underflow[HOOK_LOCAL_IN] = static_cast<unsigned>(in);
    layout.hookEntry[HOOK_FORWARD] = static_cast<unsigned>(fwd);
    layout.underflow[HOOK_FORWARD] = static_cast<unsigned>(fwd);
    layout.hookEntry[HOOK_LOCAL_OUT] = static_cast<unsigned>(out);
    layout.underflow[HOOK_LOCAL_OUT] = static_cast<unsigned>(out);
    layout.numEntries = CountV4Entries(blob);

    XtTableLayout outLayout;
    const std::vector<uint8_t> assembled = XtAssembleMirror(blob, layout,
        MakeSpec(false, XtRuleKind::FILTER_FORWARD_REJECT, HOOK_FORWARD, TEST_PREFIX),
        outLayout);
    ASSERT_FALSE(assembled.empty());

    // the v4 filter chain: 2 rejects (tcp/udp) + the catch-all reject +
    // RETURN tail; three REJECT targets by name. The walk starts past the
    // ERROR head entry - the head itself would trip the terminator check.
    const size_t ourHead = FindChainHead(assembled, false, "sbx_hzzzzzzz_fwd");
    ASSERT_NE(0u, ourHead);
    size_t rejects = 0;
    for (size_t off = NextEntryAt(assembled, ourHead); off < assembled.size();
         off = NextEntryAt(assembled, off)) {
        if (TargetNameAt(assembled, off) == "ERROR") {
            break;
        }
        if (TargetNameAt(assembled, off) == "REJECT") {
            rejects++;
        }
    }
    EXPECT_EQ(FILTER_REJECTS, rejects);
}

/**
 * @tc.name: XtAssembleMirror006
 * @tc.desc: DNAT target revision 2 carries the loopback destination and the
 *           selected proxy port; a different port changes the target bytes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtAssembleMirror006, TestSize.Level0)
{
    const TestTable t = BuildForeignTable();
    XtTableLayout lay1;
    const std::vector<uint8_t> a = XtAssembleMirror(t.blob, t.layout,
        MakeSpec(false, XtRuleKind::NAT_DNAT, HOOK_PRE_ROUTING, TEST_PREFIX, TEST_PORT), lay1);
    XtTableLayout lay2;
    const std::vector<uint8_t> b = XtAssembleMirror(t.blob, t.layout,
        MakeSpec(false, XtRuleKind::NAT_DNAT, HOOK_PRE_ROUTING, TEST_PREFIX, TEST_PORT_ALT),
        lay2);
    ASSERT_FALSE(a.empty());
    ASSERT_FALSE(b.empty());
    EXPECT_NE(a, b);

    auto checkTargets = [](const std::vector<uint8_t> &blob, uint16_t port) {
        size_t count = 0;
        size_t off = 0;
        while (off + sizeof(ipt_entry) <= blob.size()) {
            if (TargetNameAt(blob, off) == "DNAT") {
                uint16_t toff = 0;
                EXPECT_EQ(0, memcpy_s(&toff, sizeof(toff),
                    blob.data() + off + offsetof(ipt_entry, target_offset), sizeof(toff)));
                const auto *target = reinterpret_cast<const xt_entry_target *>(
                    blob.data() + off + toff);
                EXPECT_EQ(DNAT_REV, target->u.user.revision);
                EXPECT_EQ(DNAT_TARGET_SIZE, target->u.user.target_size);
                const uint8_t *data = reinterpret_cast<const uint8_t *>(target) +
                    sizeof(xt_entry_target);
                uint32_t flags = 0;
                uint32_t minIp = 0;
                uint16_t minPort = 0;
                uint16_t maxPort = 0;
                EXPECT_EQ(0, memcpy_s(&flags, sizeof(flags), data, sizeof(flags)));
                EXPECT_EQ(0, memcpy_s(&minIp, sizeof(minIp), data + DNAT_MIN_IP_OFF,
                    sizeof(minIp)));
                EXPECT_EQ(0, memcpy_s(&minPort, sizeof(minPort), data + DNAT_MIN_PORT_OFF,
                    sizeof(minPort)));
                EXPECT_EQ(0, memcpy_s(&maxPort, sizeof(maxPort), data + DNAT_MAX_PORT_OFF,
                    sizeof(maxPort)));
                EXPECT_EQ(DNAT_FLAGS, flags);
                EXPECT_EQ(htonl(0x7F000001u), minIp);
                EXPECT_EQ(htons(port), minPort);
                EXPECT_EQ(htons(port), maxPort);
                count++;
            }
            off = NextEntryAt(blob, off);
        }
        return count;
    };
    EXPECT_EQ(DNAT_RULES, checkTargets(a, TEST_PORT));
    EXPECT_EQ(DNAT_RULES, checkTargets(b, TEST_PORT_ALT));
}

/**
 * @tc.name: XtAssembleMirror007
 * @tc.desc: The v6 filter ruleset, built through the v6 entry layout
 *           (ip6t_entry offsets): the chain carries the icmpv6 NS/NA pass
 *           rules (proto 58, "icmp6" match, types 135/136) ahead of three
 *           REJECT rules and the RETURN tail; the FORWARD jump's verdict is
 *           the ABSOLUTE offset of the chain's first rule
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtAssembleMirror007, TestSize.Level0)
{
    const V6FilterTable t = BuildV6FilterTable();
    XtTableLayout outLayout;
    const std::vector<uint8_t> assembled = XtAssembleMirror(t.blob, t.layout,
        MakeSpec(true, XtRuleKind::FILTER_FORWARD_REJECT, HOOK_FORWARD, TEST_PREFIX),
        outLayout);
    ASSERT_FALSE(assembled.empty());

    const size_t ourHead = FindChainHead(assembled, true, "sbx_hzzzzzzz_fwd");
    ASSERT_NE(0u, ourHead);

    // the chain body: the icmpv6 pass rules (NS then NA), the REJECTs,
    // the RETURN tail
    size_t off = NextEntryAt6(assembled, ourHead);
    for (const uint8_t type : {ICMPV6_TYPE_NS, ICMPV6_TYPE_NA}) {
        EXPECT_EQ(IPPROTO_ICMPV6_TEST, ProtoAt6(assembled, off));
        EXPECT_EQ(IP6T_F_PROTO, FlagsAt6(assembled, off));
        EXPECT_EQ(std::string("icmp6"), MatchNameAt6(assembled, off));
        EXPECT_EQ(static_cast<int>(type), static_cast<int>(MatchTypeAt6(assembled, off)));
        off = NextEntryAt6(assembled, off);
    }
    for (size_t i = 0; i < FILTER_REJECTS; i++) {
        EXPECT_EQ(std::string("REJECT"), TargetNameAt6(assembled, off));
        // tcp and udp carry their protocol; the catch-all matches any.
        EXPECT_EQ(i < FILTER_REJECTS - 1 ? IP6T_F_PROTO : 0, FlagsAt6(assembled, off));
        off = NextEntryAt6(assembled, off);
    }
    EXPECT_EQ(VERDICT_RETURN, VerdictAt6(assembled, off));

    // the fresh jump sits at FORWARD's hook entry (of a single-entry chain
    // the hook entry and the underflow coincide) and jumps to the chain's
    // first rule by absolute offset; the underflow (policy entry) follows it
    const size_t jump = outLayout.hookEntry[HOOK_FORWARD];
    const int jumpVerdict = VerdictAt6(assembled, jump);
    ASSERT_GT(jumpVerdict, 0);
    EXPECT_EQ(ChainFirstRuleAt(assembled, true, ourHead), static_cast<size_t>(jumpVerdict));
    EXPECT_EQ(VERDICT_ACCEPT, VerdictAt6(assembled, NextEntryAt6(assembled, jump)));
}

/**
 * @tc.name: XtAssembleMirror008
 * @tc.desc: The v4 NAT chain has two DNAT rules, both pinned to the sandbox
 *           address pool as the source: TCP matches all destinations, UDP
 *           matches 10.150.0.0/16 and dport proxyPort through the xt_tcpudp
 *           matcher; a spoofed foreign source matches neither
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtAssembleMirror008, TestSize.Level0)
{
    const TestTable t = BuildForeignTable();
    XtTableLayout outLayout;
    const std::vector<uint8_t> assembled = XtAssembleMirror(t.blob, t.layout,
        MakeSpec(false, XtRuleKind::NAT_DNAT, HOOK_PRE_ROUTING, TEST_PREFIX, TEST_PORT),
        outLayout);
    ASSERT_FALSE(assembled.empty());

    const size_t ourHead = FindChainHead(assembled, false, "sbx_hzzzzzzz_nat");
    ASSERT_NE(0u, ourHead);
    size_t off = NextEntryAt(assembled, ourHead);

    const auto *tcpEntry = reinterpret_cast<const ipt_entry *>(assembled.data() + off);
    EXPECT_EQ(6, tcpEntry->ip.proto);
    EXPECT_EQ(htonl(TEST_SANDBOX_NETWORK_V4), tcpEntry->ip.src.s_addr);
    EXPECT_EQ(htonl(0xFFFF0000u), tcpEntry->ip.smsk.s_addr);
    EXPECT_EQ(std::string("DNAT"), TargetNameAt(assembled, off));
    EXPECT_EQ(sizeof(ipt_entry), tcpEntry->target_offset);
    off = NextEntryAt(assembled, off);

    const auto *udpEntry = reinterpret_cast<const ipt_entry *>(assembled.data() + off);
    EXPECT_EQ(17, udpEntry->ip.proto);
    EXPECT_EQ(htonl(TEST_SANDBOX_NETWORK_V4), udpEntry->ip.src.s_addr);
    EXPECT_EQ(htonl(0xFFFF0000u), udpEntry->ip.smsk.s_addr);
    EXPECT_EQ(htonl(TEST_SANDBOX_NETWORK_V4), udpEntry->ip.dst.s_addr);
    EXPECT_EQ(htonl(0xFFFF0000u), udpEntry->ip.dmsk.s_addr);
    EXPECT_EQ(std::string("DNAT"), TargetNameAt(assembled, off));
    const auto *udpMatch = reinterpret_cast<const xt_entry_match *>(
        assembled.data() + off + sizeof(ipt_entry));
    ASSERT_EQ(0, memcmp(udpMatch->u.user.name, "udp", sizeof("udp")));
    EXPECT_EQ(0, udpMatch->u.user.revision);
    EXPECT_EQ(XtAlign(sizeof(xt_entry_match) + sizeof(xt_udp)), udpMatch->u.user.match_size);
    const auto *udpInfo = reinterpret_cast<const xt_udp *>(
        assembled.data() + off + sizeof(ipt_entry) + sizeof(xt_entry_match));
    EXPECT_EQ(0, udpInfo->spts[0]);
    EXPECT_EQ(0xFFFF, udpInfo->spts[1]);
    EXPECT_EQ(TEST_PORT, udpInfo->dpts[0]);
    EXPECT_EQ(TEST_PORT, udpInfo->dpts[1]);
    off = NextEntryAt(assembled, off);
    EXPECT_EQ(VERDICT_RETURN, VerdictAt(assembled, off));

    const size_t jump = outLayout.hookEntry[HOOK_PRE_ROUTING];
    const auto *jumpEntry = reinterpret_cast<const ipt_entry *>(assembled.data() + jump);
    EXPECT_EQ(0, strncmp(jumpEntry->ip.iniface, TEST_PREFIX, strlen(TEST_PREFIX)));
    EXPECT_EQ(0xFF, jumpEntry->ip.iniface_mask[0]);
    EXPECT_EQ(ChainFirstRuleAt(assembled, false, ourHead),
        static_cast<size_t>(VerdictAt(assembled, jump)));
}

/**
 * @tc.name: XtAssembleMirror009
 * @tc.desc: A verdict pointing INTO the replaced chain region (a foreign
 *           reference deeper than the first rule) is remapped to the new
 *           chain's first rule
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtAssembleMirror009, TestSize.Level0)
{
    const RegionTable t = BuildRegionJumpTable();
    XtTableLayout outLayout;
    const std::vector<uint8_t> out = XtAssembleMirror(t.blob, t.layout,
        MakeSpec(false, XtRuleKind::NAT_DNAT, HOOK_PRE_ROUTING, TEST_PREFIX, TEST_PORT),
        outLayout);
    ASSERT_FALSE(out.empty());

    // the chain exists exactly once: replaced, not duplicated
    const size_t ours = FindChainHead(out, false, "sbx_hzzzzzzz_nat");
    ASSERT_NE(0u, ours);
    const size_t ourEnd = FindChainEnd(out, false, "sbx_hzzzzzzz_nat");
    const size_t ohHeadOut = FindChainHead(out, false, "oh_x");
    ASSERT_NE(0u, ohHeadOut);

    // the region jump lands on the NEW chain's first rule
    const size_t newFirstRule = NextEntryAt(out, ours);
    EXPECT_EQ(newFirstRule, static_cast<size_t>(VerdictAt(out, t.regionJump)))
        << "a verdict into the replaced region must land on the new first rule";
    // the plain foreign jump still lands on oh_x's first rule, untouched
    EXPECT_EQ(NextEntryAt(out, ohHeadOut), static_cast<size_t>(VerdictAt(out, t.ohJump)));
    // exactly one verdict points into our region: the foreign one counts as
    // the jump, so no fresh jump of ours was added
    EXPECT_EQ(1u, CountVerdictsIntoRegion(out, ours, ourEnd));
}

/**
 * @tc.name: XtAssembleMirror010
 * @tc.desc: A verdict pointing exactly at the replaced region's START (the
 *           chain's ERROR head offset) is remapped to the new chain's first
 *           rule - the region boundary is inclusive at the head
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtAssembleMirror010, TestSize.Level0)
{
    RegionTable t = BuildRegionJumpTable();
    const size_t ourHead = FindChainHead(t.blob, false, "sbx_hzzzzzzz_nat");
    ASSERT_NE(0u, ourHead);
    PatchVerdict(t.blob, t.regionJump, ourHead);  // aim at the region's head offset

    XtTableLayout outLayout;
    const std::vector<uint8_t> out = XtAssembleMirror(t.blob, t.layout,
        MakeSpec(false, XtRuleKind::NAT_DNAT, HOOK_PRE_ROUTING, TEST_PREFIX, TEST_PORT),
        outLayout);
    ASSERT_FALSE(out.empty());
    const size_t ours = FindChainHead(out, false, "sbx_hzzzzzzz_nat");
    ASSERT_NE(0u, ours);
    EXPECT_EQ(ChainFirstRuleAt(out, false, ours), static_cast<size_t>(VerdictAt(out, t.regionJump)))
        << "a verdict at the region head must land on the new first rule";
}

/**
 * @tc.name: XtAssembleMirror011
 * @tc.desc: A verdict pointing exactly at the replaced region's END (one past
 *           the last rule) is NOT collapsed into the region: it shifts with
 *           the edits and lands on the new region's end boundary
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtAssembleMirror011, TestSize.Level0)
{
    RegionTable t = BuildRegionJumpTable();
    const size_t ourEnd = FindChainEnd(t.blob, false, "sbx_hzzzzzzz_nat");
    ASSERT_NE(0u, ourEnd);
    PatchVerdict(t.blob, t.regionJump, ourEnd);  // aim one past the region

    XtTableLayout outLayout;
    const std::vector<uint8_t> out = XtAssembleMirror(t.blob, t.layout,
        MakeSpec(false, XtRuleKind::NAT_DNAT, HOOK_PRE_ROUTING, TEST_PREFIX, TEST_PORT),
        outLayout);
    ASSERT_FALSE(out.empty());
    const size_t newEnd = FindChainEnd(out, false, "sbx_hzzzzzzz_nat");
    ASSERT_NE(0u, newEnd);
    EXPECT_EQ(newEnd, static_cast<size_t>(VerdictAt(out, t.regionJump)))
        << "a verdict at the region end must follow the shift, not enter the region";
}

/**
 * @tc.name: XtAssembleMirror012
 * @tc.desc: A verdict pointing past the jump INSERTION point (the hook
 *           chain's underflow/policy) follows the policy entry as the fresh
 *           jump is inserted at the chain head ahead of it
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtAssembleMirror012, TestSize.Level0)
{
    TestTable t = BuildForeignTable();
    // Repoint the foreign jump at PREROUTING's policy (the underflow offset).
    PatchVerdict(t.blob, t.foreignJumpAt, t.layout.underflow[HOOK_PRE_ROUTING]);

    XtTableLayout outLayout;
    const std::vector<uint8_t> out = XtAssembleMirror(t.blob, t.layout,
        MakeSpec(false, XtRuleKind::NAT_DNAT, HOOK_PRE_ROUTING, TEST_PREFIX, TEST_PORT),
        outLayout);
    ASSERT_FALSE(out.empty());
    // our fresh jump took the old foreign-jump offset (the hook entry); the
    // repointed foreign jump sits right behind it
    const size_t foreignJump = NextEntryAt(out, t.foreignJumpAt);
    EXPECT_EQ(outLayout.underflow[HOOK_PRE_ROUTING],
        static_cast<size_t>(VerdictAt(out, foreignJump)))
        << "a verdict past the insertion point must track the shifted policy";
}

/**
 * @tc.name: XtAssembleMirror013
 * @tc.desc: The v6 foreign-jump remap: a v6 FORWARD jump into a foreign chain
 *           still lands on that chain's first rule after the install shifts
 *           the blob (the v4 remap is pinned by 002; this is its v6 twin)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtAssembleMirror013, TestSize.Level0)
{
    std::vector<uint8_t> blob;
    const size_t fwdJump = BeginEntry6(blob);
    EndStandardEntry6(blob, fwdJump, 0, "eth0");  // verdict patched below
    const size_t fwdPolicy = BeginEntry6(blob);
    EndStandardEntry6(blob, fwdPolicy, VERDICT_ACCEPT);
    const size_t ohHead = BeginEntry6(blob);
    EndErrorEntry6(blob, ohHead, "oh_x");
    const size_t ohRule = BeginEntry6(blob);
    EndStandardEntry6(blob, ohRule, VERDICT_RETURN);
    const size_t sentinel = BeginEntry6(blob);
    EndErrorEntry6(blob, sentinel, "ERROR");
    PatchVerdict6(blob, fwdJump, ohRule);

    XtTableLayout layout;
    layout.validHooks = 1u << HOOK_FORWARD;
    layout.hookEntry[HOOK_FORWARD] = static_cast<unsigned>(fwdJump);
    layout.underflow[HOOK_FORWARD] = static_cast<unsigned>(fwdPolicy);
    layout.numEntries = CountV6Entries(blob);

    XtTableLayout outLayout;
    const std::vector<uint8_t> out = XtAssembleMirror(blob, layout,
        MakeSpec(true, XtRuleKind::FILTER_FORWARD_REJECT, HOOK_FORWARD, TEST_PREFIX),
        outLayout);
    ASSERT_FALSE(out.empty());
    const size_t ohHeadOut = FindChainHead(out, true, "oh_x");
    ASSERT_NE(0u, ohHeadOut);
    // our fresh jump took the hook entry (the "-I ... 1" position); the v6
    // foreign jump it pushed down follows it
    const size_t ourJump = outLayout.hookEntry[HOOK_FORWARD];
    const size_t foreignJump = NextEntryAt6(out, ourJump);
    EXPECT_EQ(NextEntryAt6(out, ohHeadOut), static_cast<size_t>(VerdictAt6(out, foreignJump)))
        << "the v6 foreign jump must follow the shifted oh_x first rule";
    ASSERT_NE(0u, FindChainHead(out, true, "sbx_hzzzzzzz_fwd"));
}

/**
 * @tc.name: XtAssembleMirror014
 * @tc.desc: A kernel layout whose underflow lies beyond the entries blob is
 *           refused (empty result), never dereferenced - the layout
 *           self-consistency gate (MAJOR regression: OOB read via EntryNext)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtAssembleMirror014, TestSize.Level0)
{
    const TestTable t = BuildForeignTable();
    XtTableLayout bad = t.layout;
    bad.underflow[HOOK_PRE_ROUTING] = 100000;  // far past the blob's end

    XtTableLayout outLayout;
    const std::vector<uint8_t> out = XtAssembleMirror(t.blob, bad,
        MakeSpec(false, XtRuleKind::NAT_DNAT, HOOK_PRE_ROUTING, TEST_PREFIX, TEST_PORT),
        outLayout);
    EXPECT_TRUE(out.empty()) << "an out-of-table underflow must be refused";
}

/**
 * @tc.name: XtAssembleMirror015
 * @tc.desc: An entry whose standard target claims 40 bytes but only 32 fit
 *           before the entry end is not read as a standard target: the
 *           verdict read is bounded and the install still builds our chain
 *           (MAJOR regression: 4-byte OOB verdict read; run under ASAN)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtAssembleMirror015, TestSize.Level0)
{
    const size_t hdr = sizeof(ipt_entry);
    const size_t entryLen = hdr + sizeof(xt_entry_target);  // only a 32-byte target fits
    std::vector<uint8_t> blob(entryLen, 0);
    PutU16(blob, offsetof(ipt_entry, target_offset), static_cast<uint16_t>(hdr));
    PutU16(blob, offsetof(ipt_entry, next_offset), static_cast<uint16_t>(entryLen));
    auto *target = reinterpret_cast<xt_entry_target *>(blob.data() + hdr);
    target->u.user.target_size = static_cast<uint16_t>(XtAlign(sizeof(xt_standard_target)));  // claims 40
    target->u.user.name[0] = '\0';  // the "standard target" discriminator

    XtTableLayout layout;
    layout.validHooks = 1u << HOOK_PRE_ROUTING;
    layout.hookEntry[HOOK_PRE_ROUTING] = 0;
    layout.underflow[HOOK_PRE_ROUTING] = 0;
    layout.numEntries = 1;

    XtTableLayout outLayout;
    const std::vector<uint8_t> out = XtAssembleMirror(blob, layout,
        MakeSpec(false, XtRuleKind::NAT_DNAT, HOOK_PRE_ROUTING, TEST_PREFIX, TEST_PORT),
        outLayout);
    // The truncated target is refused as a standard target (no OOB verdict
    // read); the install proceeds and our chain is built with a fresh jump.
    ASSERT_FALSE(out.empty());
    EXPECT_NE(0u, FindChainHead(out, false, "sbx_hzzzzzzz_nat"));
}

/**
 * @tc.name: XtAssembleMirror016
 * @tc.desc: The v6 filter INPUT ruleset: the chain is named _in and
 *           carries the icmpv6 NS/NA pass rules, tcp and udp RETURN passes,
 *           one catch-all REJECT and the RETURN tail; the INPUT jump's
 *           verdict is the ABSOLUTE offset of the chain's first rule, the
 *           policy entry follows it; FORWARD is left without a jump
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtAssembleMirror016, TestSize.Level0)
{
    const V6FilterTable t = BuildV6FilterTable();
    XtDrainageSpec spec = MakeSpec(true, XtRuleKind::FILTER_INPUT, HOOK_LOCAL_IN, TEST_PREFIX);
    XtTableLayout outLayout;
    const std::vector<uint8_t> assembled = XtAssembleMirror(t.blob, t.layout, spec, outLayout);
    ASSERT_FALSE(assembled.empty());

    const size_t ourHead = FindChainHead(assembled, true, "sbx_hzzzzzzz_in");
    ASSERT_NE(0u, ourHead);
    // Only the INPUT chain of ours is in the table.
    EXPECT_EQ(0u, FindChainHead(assembled, true, "sbx_hzzzzzzz_fwd"));
    EXPECT_EQ(0u, FindChainHead(assembled, true, "sbx_hzzzzzzz_nat"));

    // the chain body: the icmpv6 pass rules (NS then NA), the tcp/udp passes,
    // the one REJECT, the RETURN tail
    size_t off = NextEntryAt6(assembled, ourHead);
    for (const uint8_t type : {ICMPV6_TYPE_NS, ICMPV6_TYPE_NA}) {
        EXPECT_EQ(IPPROTO_ICMPV6_TEST, ProtoAt6(assembled, off));
        EXPECT_EQ(std::string("icmp6"), MatchNameAt6(assembled, off));
        EXPECT_EQ(static_cast<int>(type), static_cast<int>(MatchTypeAt6(assembled, off)));
        EXPECT_EQ(VERDICT_RETURN, VerdictAt6(assembled, off));
        off = NextEntryAt6(assembled, off);
    }
    for (const uint16_t proto : {IPPROTO_TCP_TEST, IPPROTO_UDP_TEST}) {
        EXPECT_EQ(proto, ProtoAt6(assembled, off));
        EXPECT_EQ(std::string(""), TargetNameAt6(assembled, off));
        EXPECT_EQ(VERDICT_RETURN, VerdictAt6(assembled, off));
        off = NextEntryAt6(assembled, off);
    }
    // the catch-all: no protocol, REJECT
    EXPECT_EQ(0, ProtoAt6(assembled, off));
    EXPECT_EQ(std::string("REJECT"), TargetNameAt6(assembled, off));
    off = NextEntryAt6(assembled, off);
    EXPECT_EQ(VERDICT_RETURN, VerdictAt6(assembled, off));
    EXPECT_EQ(FindChainEnd(assembled, true, "sbx_hzzzzzzz_in"), NextEntryAt6(assembled, off));

    // the fresh jump sits at INPUT's hook entry and jumps to the chain's
    // first rule by absolute offset; the underflow (policy entry) follows it
    const size_t jump = outLayout.hookEntry[HOOK_LOCAL_IN];
    const int jumpVerdict = VerdictAt6(assembled, jump);
    ASSERT_GT(jumpVerdict, 0);
    EXPECT_EQ(ChainFirstRuleAt(assembled, true, ourHead), static_cast<size_t>(jumpVerdict));
    EXPECT_EQ(VERDICT_ACCEPT, VerdictAt6(assembled, NextEntryAt6(assembled, jump)));
    EXPECT_EQ(outLayout.underflow[HOOK_LOCAL_IN], NextEntryAt6(assembled, jump));

    // FORWARD keeps its policy-only shape: hook entry and underflow coincide
    // and the entry there still accepts
    const size_t fwdPolicy = outLayout.hookEntry[HOOK_FORWARD];
    EXPECT_EQ(outLayout.underflow[HOOK_FORWARD], fwdPolicy);
    EXPECT_EQ(VERDICT_ACCEPT, VerdictAt6(assembled, fwdPolicy));

    // entry count: the table's own plus the chain (head, 5 rules, tail)
    // and the jump
    EXPECT_EQ(t.layout.numEntries + 8u, outLayout.numEntries);
}

// The v4 entry's upper-layer protocol number.
uint8_t ProtoAt(const std::vector<uint8_t> &blob, size_t off)
{
    return blob[off + offsetof(ipt_entry, ip) + offsetof(ipt_ip, proto)];
}

/**
 * @tc.name: XtAssembleMirror017
 * @tc.desc: The v4 filter INPUT ruleset: on a table with a foreign
 *           PREROUTING jump and user chain, the _in chain carries the tcp
 *           and udp RETURN passes, one catch-all REJECT and the RETURN tail
 *           (no icmpv6 rules on v4); the INPUT jump is inserted before the
 *           policy; the foreign PREROUTING rule and its jump survive
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtAssembleMirror017, TestSize.Level0)
{
    const TestTable t = BuildForeignTable();
    XtDrainageSpec spec = MakeSpec(false, XtRuleKind::FILTER_INPUT, HOOK_LOCAL_IN, TEST_PREFIX,
        TEST_PORT);
    XtTableLayout outLayout;
    const std::vector<uint8_t> assembled = XtAssembleMirror(t.blob, t.layout, spec, outLayout);
    ASSERT_FALSE(assembled.empty());

    const size_t ourHead = FindChainHead(assembled, false, "sbx_hzzzzzzz_in");
    ASSERT_NE(0u, ourHead);
    EXPECT_EQ(0u, FindChainHead(assembled, false, "sbx_hzzzzzzz_fwd"));
    EXPECT_EQ(0u, FindChainHead(assembled, false, "sbx_hzzzzzzz_nat"));

    // the chain body: tcp, udp to 127.0.0.1:<proxyPort> (RETURN), the
    // catch-all REJECT, the tail
    size_t off = NextEntryAt(assembled, ourHead);
    for (const uint8_t proto : {IPPROTO_TCP_TEST, IPPROTO_UDP_TEST}) {
        ExpectV4ProxyPassRule(assembled, off, proto);
        off = NextEntryAt(assembled, off);
    }
    EXPECT_EQ(0, ProtoAt(assembled, off));
    EXPECT_EQ(std::string("REJECT"), TargetNameAt(assembled, off));
    off = NextEntryAt(assembled, off);
    EXPECT_EQ(VERDICT_RETURN, VerdictAt(assembled, off));
    EXPECT_EQ(FindChainEnd(assembled, false, "sbx_hzzzzzzz_in"), NextEntryAt(assembled, off));

    // the INPUT jump: inserted before the policy entry, iface-matched, its
    // verdict the chain's first rule
    const size_t jump = outLayout.hookEntry[HOOK_LOCAL_IN];
    EXPECT_EQ(t.layout.underflow[HOOK_LOCAL_IN], jump);
    const int jumpVerdict = VerdictAt(assembled, jump);
    ASSERT_GT(jumpVerdict, 0);
    EXPECT_EQ(ChainFirstRuleAt(assembled, false, ourHead), static_cast<size_t>(jumpVerdict));
    EXPECT_EQ(VERDICT_ACCEPT, VerdictAt(assembled, NextEntryAt(assembled, jump)));
    EXPECT_EQ(outLayout.underflow[HOOK_LOCAL_IN], NextEntryAt(assembled, jump));

    // the foreign PREROUTING rule still jumps to oh_x's first rule, which
    // moved down by the INPUT jump inserted ahead of it
    EXPECT_EQ(t.foreignJumpAt, outLayout.hookEntry[HOOK_PRE_ROUTING]);
    EXPECT_EQ(static_cast<int>(t.foreignFirstRule + V4_JUMP_SIZE),
        VerdictAt(assembled, t.foreignJumpAt));

    // entry count: the table's own plus the chain (head, 3 rules, tail) and
    // the jump
    EXPECT_EQ(t.layout.numEntries + 6u, outLayout.numEntries);
}

static bool SameLayout(const XtTableLayout &a, const XtTableLayout &b)
{
    if (a.validHooks != b.validHooks || a.numEntries != b.numEntries) {
        return false;
    }
    return memcmp(a.hookEntry, b.hookEntry, sizeof(a.hookEntry)) == 0 &&
        memcmp(a.underflow, b.underflow, sizeof(a.underflow)) == 0;
}

static void ExpectRoundTrip(const std::vector<uint8_t> &blob, const XtTableLayout &layout,
    const XtDrainageSpec &spec)
{
    XtTableLayout installedLayout;
    const std::vector<uint8_t> installed = XtAssembleMirror(blob, layout, spec, installedLayout);
    ASSERT_FALSE(installed.empty());
    EXPECT_NE(blob, installed);

    XtTableLayout removedLayout;
    std::vector<uint8_t> removed;
    ASSERT_TRUE(XtRemoveMirror(installed, installedLayout, spec, removed, removedLayout));
    EXPECT_EQ(blob, removed);
    EXPECT_TRUE(SameLayout(layout, removedLayout));
}

/**
 * @tc.name: XtRemoveMirror001
 * @tc.desc: Removing what an install added gives back the original table,
 *           byte for byte and with the original layout, for v4 nat
 *           PREROUTING, v4 filter INPUT, v6 filter FORWARD and v6 filter INPUT
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtRemoveMirror001, TestSize.Level0)
{
    const TestTable v4 = BuildForeignTable();
    ExpectRoundTrip(v4.blob, v4.layout,
        MakeSpec(false, XtRuleKind::NAT_DNAT, HOOK_PRE_ROUTING, TEST_PREFIX, TEST_PORT));
    ExpectRoundTrip(v4.blob, v4.layout,
        MakeSpec(false, XtRuleKind::FILTER_INPUT, HOOK_LOCAL_IN, TEST_PREFIX, TEST_PORT));

    const V6FilterTable v6 = BuildV6FilterTable();
    ExpectRoundTrip(v6.blob, v6.layout,
        MakeSpec(true, XtRuleKind::FILTER_FORWARD_REJECT, HOOK_FORWARD, TEST_PREFIX));
    ExpectRoundTrip(v6.blob, v6.layout,
        MakeSpec(true, XtRuleKind::FILTER_INPUT, HOOK_LOCAL_IN, TEST_PREFIX));
}

/**
 * @tc.name: XtRemoveMirror002
 * @tc.desc: A table without our chain is returned unchanged: the removal is
 *           a no-op, not an error, so a second cleanup converges
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtRemoveMirror002, TestSize.Level0)
{
    const TestTable t = BuildForeignTable();
    XtTableLayout outLayout;
    std::vector<uint8_t> out;
    ASSERT_TRUE(XtRemoveMirror(t.blob, t.layout,
        MakeSpec(false, XtRuleKind::NAT_DNAT, HOOK_PRE_ROUTING, TEST_PREFIX, TEST_PORT),
        out, outLayout));
    EXPECT_EQ(t.blob, out);
    EXPECT_TRUE(SameLayout(t.layout, outLayout));
}

/**
 * @tc.name: XtRemoveMirror003
 * @tc.desc: A rule that is not on the install's hook but still jumps into our
 *           chain makes the removal refuse: dropping the chain would leave
 *           that verdict pointing nowhere. Here the jump sits on PREROUTING
 *           while the removal is for the INPUT hook
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtRemoveMirror003, TestSize.Level0)
{
    const RegionTable t = BuildRegionJumpTable();
    XtDrainageSpec spec = MakeSpec(false, XtRuleKind::NAT_DNAT, HOOK_LOCAL_IN, TEST_PREFIX,
        TEST_PORT);
    XtTableLayout outLayout;
    std::vector<uint8_t> out;
    EXPECT_FALSE(XtRemoveMirror(t.blob, t.layout, spec, out, outLayout));
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.name: XtRemoveMirror004
 * @tc.desc: The hook absent from valid_hooks is refused, as in the install
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxXtTest, XtRemoveMirror004, TestSize.Level0)
{
    const TestTable t = BuildForeignTable();
    XtTableLayout outLayout;
    std::vector<uint8_t> out;
    EXPECT_FALSE(XtRemoveMirror(t.blob, t.layout,
        MakeSpec(false, XtRuleKind::FILTER_FORWARD_REJECT, HOOK_FORWARD, TEST_PREFIX),
        out, outLayout));
    EXPECT_TRUE(out.empty());
}

} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS
