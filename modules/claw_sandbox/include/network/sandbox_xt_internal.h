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

#ifndef CLAW_SANDBOX_XT_INTERNAL_H
#define CLAW_SANDBOX_XT_INTERNAL_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "network/sandbox_xt.h"

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

// The uapi XT_ALIGN macro uses typeof, which the device toolchain's C++
// dialect rejects; same arithmetic without it.
constexpr size_t XT_ALIGNTO = 8;
inline constexpr size_t XtAlign(size_t s)
{
    return (s + XT_ALIGNTO - 1) & ~(XT_ALIGNTO - 1);
}

constexpr char XT_TABLE_NAT[] = "nat";
constexpr size_t DRAINAGE_TABLE_COUNT = 5;

struct TableBlob {
    std::vector<uint8_t> bytes;
    uint32_t validHooks = 0;
    uint32_t hookEntry[NUM_HOOKS] = {0, 0, 0, 0, 0};
    uint32_t underflow[NUM_HOOKS] = {0, 0, 0, 0, 0};
    uint32_t numEntries = 0;
    uint32_t size = 0;
    bool v6 = false;
};

// The ERROR head entry and the end of the chain's body.
struct ChainSpan {
    size_t head = 0;
    size_t end = 0;
};

struct ChainLocation {
    bool haveChain = false;
    size_t chainHead = 0;
    size_t chainEnd = 0;
    size_t tailSentinel = 0;
};

struct ChainContent {
    std::string name;
    std::vector<uint8_t> chain;
    std::vector<uint8_t> jump;
};

const char *FamilyName(bool v6);
size_t EntryHeaderSize(bool v6);
uint16_t BlobNext(const std::vector<uint8_t> &blob, bool v6, size_t off);
uint16_t BlobTargetOffset(const std::vector<uint8_t> &blob, bool v6, size_t off);

bool GetTable(int fd, TableBlob &b, const char *table, bool v6, std::string &err);
std::vector<ChainSpan> FindUserChains(const TableBlob &blob, std::string &err);
TableBlob MakeTableBlob(const std::vector<uint8_t> &blob, bool v6, const XtTableLayout &layout);
bool LayoutWithinTable(const TableBlob &b);
void LocateChainAndSentinel(const TableBlob &blob, const std::vector<ChainSpan> &spans,
    const std::string &chainName, ChainLocation &loc);

bool ExistingRulesConflict(const TableBlob &tableBlob, const XtDrainageSpec &spec,
    const ChainContent &content, bool &chainMatches, bool &jumpMatches);

const char *TableNameOf(const XtDrainageSpec &spec);
std::string ChainNameOf(const XtDrainageSpec &spec);
bool BuildChainContent(const XtDrainageSpec &spec, ChainContent &content);
void MakeDrainageSpecs(const std::string &vethPrefix, uint16_t proxyPort,
    XtDrainageSpec specs[DRAINAGE_TABLE_COUNT]);

} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS

#endif // CLAW_SANDBOX_XT_INTERNAL_H
