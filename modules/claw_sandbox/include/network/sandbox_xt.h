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

#ifndef CLAW_SANDBOX_XT_H
#define CLAW_SANDBOX_XT_H

#include <cstdint>
#include <string>
#include <vector>

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

/*
 * Installs one app's drainage rules through the legacy xtables ABI. Per
 * prefix, the IPv4 table carries:
 *   - sbx_<prefix>_nat in nat PREROUTING:
 *       TCP sourced from 10.150.0.0/16 -> DNAT 127.0.0.1:<proxyPort>
 *       UDP sourced from 10.150.0.0/16, to 10.150.0.0/16 with
 *         dport <proxyPort> -> DNAT 127.0.0.1:<proxyPort>
 *       (the source pin drops spoofed-source traffic onto the reject path)
 *   - sbx_<prefix>_fwd in filter FORWARD: reject forwarded traffic
 *   - sbx_<prefix>_in in filter INPUT: pass only proxy-dest tcp/udp, reject the rest
 * IPv6 carries the same two filter chains; its INPUT chain passes only
 * tcp/udp addressed to ::1 - nothing in practice, since IPv6 is not proxied.
 * All three chains are reached by one "-i <prefix>+" jump; other modules'
 * rules are not touched.
 *
 * Per table: read, rewrite the copy, commit atomically. An existing chain
 * or jump with different parameters is refused instead of overwritten; a
 * refused commit leaves the table untouched and a re-run converges. The
 * legacy ABI replaces the whole table, so two of our writers must never
 * interleave their GET/REPLACE pair: each table owns one byte in a
 * table-lock file under lockDirFd, held for the pair only. Foreign writers
 * do not take that lock, so a commit raced by one is detected by a
 * read-back and retried a bounded number of times.
 *
 * @param vethPrefix "h" + base32(uid); matches every sandbox veth of the app
 * @param proxyPort  ordinary root-netns TCP/UDP proxy port
 * @param lockDirFd  the network lock directory holding the table-lock file
 * @return false when a commit was refused (logged)
 */
bool XtInstallDrainage(const std::string &vethPrefix, uint16_t proxyPort, int lockDirFd);

// ---- the mirror assembly, exported for the unit tests: no sockets ----

constexpr size_t NUM_HOOKS = 5;

struct XtTableLayout {
    uint32_t validHooks = 0;
    uint32_t hookEntry[NUM_HOOKS] = {0, 0, 0, 0, 0};
    uint32_t underflow[NUM_HOOKS] = {0, 0, 0, 0, 0};
    uint32_t numEntries = 0;
};

enum class XtRuleKind : uint8_t {
    FILTER_FORWARD_REJECT = 0,
    FILTER_INPUT = 1,
    NAT_DNAT = 2,
};

// One chain in one table.
struct XtDrainageSpec {
    bool v6 = false;
    XtRuleKind kind = XtRuleKind::FILTER_FORWARD_REJECT;
    int hook = 0;         // PREROUTING(0), INPUT(1), FORWARD(2); must be valid
    std::string vethPrefix;
    uint16_t proxyPort = 0;
    uint32_t dstAddr = 0;      // IPv4 host byte order; valid when dstPrefixLen != 0
    uint8_t dstPrefixLen = 0;
};

struct XtChainSpan {
    size_t head = 0;
    size_t end = 0;
};

// err is set (and the return empty) on a corrupt walk.
std::vector<XtChainSpan> XtFindUserChains(const std::vector<uint8_t> &blob, bool v6,
    std::string &err);

std::string XtChainName(const std::vector<uint8_t> &blob, bool v6, const XtChainSpan &span);

/*
 * One table's new blob:
 *   - our chain replaces its previous region, or is appended before the
 *     table-tail sentinel
 *   - the hook chain gains the "-i <prefix>+" jump at its head (the
 *     "-I <chain> 1" position) when no jump into our chain exists yet, so no
 *     preceding foreign rule can divert the packet first
 *   - every positive verdict is remapped to the new offsets (a missed
 *     foreign jump is the kernel's ELOOP)
 *   - hook entry/underflow offsets shift with the edits
 * spec.hook must be present in layout.validHooks. Empty on failure (logged).
 */
std::vector<uint8_t> XtAssembleMirror(const std::vector<uint8_t> &blob, const XtTableLayout &layout,
    const XtDrainageSpec &spec, XtTableLayout &outLayout);

bool XtRemoveMirror(const std::vector<uint8_t> &blob, const XtTableLayout &layout,
    const XtDrainageSpec &spec, std::vector<uint8_t> &out, XtTableLayout &outLayout);

// Removes the app's drainage chains and jumps; only the last live sandbox of
// the app may call it (the caller proves that with the agent liveness lock).
bool XtRemoveDrainage(const std::string &vethPrefix, int lockDirFd);

} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS

#endif // CLAW_SANDBOX_XT_H
