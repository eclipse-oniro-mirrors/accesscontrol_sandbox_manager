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

#include <cerrno>
#include <chrono>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter_ipv4/ip_tables.h>
#include <linux/netfilter_ipv6/ip6_tables.h>

#include <securec.h>

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

// Entries per table sketched in the refusal diagnosis dump below.
constexpr uint32_t MAX_DUMP_ENTRIES = 48;
// A commit refused because the table changed under it (EAGAIN) is retried from
// a fresh read; any other refusal repeats every time.
constexpr int COMMIT_ATTEMPTS = 3;
constexpr int COMMIT_RETRY_PAUSE_US = 20 * 1000;

// Returns the entry's length, or the blob's size when a field cannot be
// read: the log must not crash on what it diagnoses.
static size_t DumpOneEntry(const std::vector<uint8_t> &out, size_t off, uint16_t nextLen,
    uint16_t targetOff, uint32_t idx)
{
    const auto *target = reinterpret_cast<const xt_entry_target *>(out.data() + off +
        targetOff);
    char targetName[XT_EXTENSION_MAXNAMELEN + 1] = {0};
    if (memcpy_s(targetName, sizeof(targetName), target->u.user.name,
        XT_EXTENSION_MAXNAMELEN) != 0) {
        return out.size();
    }
    char chainName[XT_EXTENSION_MAXNAMELEN + 1] = {0};
    // errorname rides a full ERROR target deep; read it only when that fits.
    const size_t errorTargetSize = XtAlign(sizeof(xt_entry_target) + XT_FUNCTION_MAXNAMELEN);
    const bool errorNameFits = static_cast<size_t>(targetOff) + errorTargetSize <= nextLen;
    const bool isErrorTarget = strcmp(targetName, IPT_ERROR_TARGET) == 0;
    if (isErrorTarget && errorNameFits) {
        const char *errorName = reinterpret_cast<const char *>(target) +
            offsetof(xt_error_target, errorname);
        if (memcpy_s(chainName, sizeof(chainName), errorName, XT_EXTENSION_MAXNAMELEN) != 0) {
            return out.size();
        }
    }
    chainName[XT_EXTENSION_MAXNAMELEN] = '\0';

    int verdict = 0;
    // The verdict needs a whole standard target; skip it when that does not fit.
    const size_t standardTargetSize = XtAlign(sizeof(xt_standard_target));
    const bool verdictFits = static_cast<size_t>(targetOff) + standardTargetSize <= nextLen;
    const bool isStandardTarget = targetName[0] == '\0';
    if (isStandardTarget && verdictFits) {
        const uint8_t *verdictPtr = out.data() + off + targetOff +
            offsetof(xt_standard_target, verdict);
        if (memcpy_s(&verdict, sizeof(verdict), verdictPtr, sizeof(verdict)) != 0) {
            return out.size();
        }
    }
    SANDBOX_LOGE("XtInstallDrainage: entry[%{public}u] @%{public}zu next=%{public}u "
                 "target='%{public}s' chain='%{public}s' verdict=%{public}d",
        idx, off, nextLen, targetName, chainName, verdict);
    return nextLen;
}

static void DumpRefusedReplace(const ipt_replace *r, bool v6, const std::vector<uint8_t> &out,
    uint32_t oldEntries)
{
    SANDBOX_LOGE("XtInstallDrainage: hdr entries=%{public}u size=%{public}u oldEntries=%{public}u",
        r->num_entries, r->size, oldEntries);
    for (size_t hook = 0; hook < NUM_HOOKS; hook++) {
        if (r->valid_hooks & (1u << hook)) {
            SANDBOX_LOGE("XtInstallDrainage: hook %{public}zu entry=%{public}u underflow=%{public}u",
                hook, r->hook_entry[hook], r->underflow[hook]);
        }
    }
    size_t off = 0;
    uint32_t idx = 0;
    while (off + EntryHeaderSize(v6) <= out.size() && idx < MAX_DUMP_ENTRIES) {
        const uint16_t nextLen = BlobNext(out, v6, off);
        const uint16_t targetOff = BlobTargetOffset(out, v6, off);
        if (nextLen < EntryHeaderSize(v6) || targetOff < EntryHeaderSize(v6) ||
            static_cast<size_t>(targetOff) + sizeof(xt_entry_target) > nextLen) {
            SANDBOX_LOGE("XtInstallDrainage: entry[%{public}u] @%{public}zu MALFORMED "
                         "next=%{public}u toff=%{public}u",
                idx, off, nextLen, targetOff);
            break;
        }
        off += DumpOneEntry(out, off, nextLen, targetOff, idx);
        idx++;
    }
}

// CommitReplace writes the v6 header through the ipt_replace shape: the
// two kernel structs must stay layout-identical for that to be sound.
static_assert(sizeof(ipt_replace) == sizeof(ip6t_replace),
    "the v6 commit path writes the v4-shaped replace header");
static_assert(offsetof(ipt_replace, entries) == offsetof(ip6t_replace, entries),
    "the v6 commit path writes the v4-shaped replace header");

// One SET_REPLACE. Returns 0 or the refusal's errno; diagnose dumps the structure on a final refusal only.
static int CommitReplace(int fd, const char *table, const TableBlob &newTable,
    uint32_t oldEntries, bool diagnose)
{
    const bool v6 = newTable.v6;
    const std::vector<uint8_t> &out = newTable.bytes;
    // repl.counters is an output buffer: the kernel writes the old counters
    // back into it after the commit. Live counter values ride inside each
    // entry's inline xt_counters, which the mirror copies byte for byte, so
    // foreign rules keep their counts across the replace.
    std::vector<xt_counters> oldCounters(oldEntries);
    std::vector<uint8_t> rep((v6 ? sizeof(ip6t_replace) : sizeof(ipt_replace)) +
        out.size(), 0);
    auto *r = reinterpret_cast<ipt_replace *>(rep.data());
    if (strncpy_s(r->name, sizeof(r->name), table, strlen(table)) != 0 ||
        memcpy_s(r->hook_entry, sizeof(r->hook_entry), newTable.hookEntry,
            sizeof(newTable.hookEntry)) != 0 ||
        memcpy_s(r->underflow, sizeof(r->underflow), newTable.underflow,
            sizeof(newTable.underflow)) != 0 ||
        memcpy_s(rep.data() + (v6 ? sizeof(ip6t_replace) : sizeof(ipt_replace)), out.size(),
            out.data(), out.size()) != 0) {
        SANDBOX_LOGE("XtInstallDrainage: replace header build failed");
        return EINVAL;
    }
    r->valid_hooks = newTable.validHooks;
    r->size = static_cast<unsigned int>(out.size());
    r->counters = oldCounters.data();
    r->num_counters = oldEntries;
    r->num_entries = newTable.numEntries;

    const int level = v6 ? IPPROTO_IPV6 : IPPROTO_IP;
    const int opt = v6 ? IP6T_SO_SET_REPLACE : IPT_SO_SET_REPLACE;
    if (setsockopt(fd, level, opt, rep.data(), static_cast<socklen_t>(rep.size())) != 0) {
        const int savedErr = errno;
        SANDBOX_LOGE("XtInstallDrainage: %{public}s/%{public}s commit refused err=%{public}d: %{public}s",
            FamilyName(v6), table, savedErr, strerror(savedErr));
        if (diagnose) {
            DumpRefusedReplace(r, v6, out, oldEntries);
        }
        return savedErr;
    }
    return 0;
}

// Reads one table and validates its walk and layout before any edit.
static bool ReadTableForSpec(int fd, const XtDrainageSpec &spec, const char *table,
    TableBlob &tableBlob, XtTableLayout &layout)
{
    const bool v6 = spec.v6;
    std::string err;
    if (!GetTable(fd, tableBlob, table, v6, err)) {
        SANDBOX_LOGE("XtDrainage: %{public}s/%{public}s read failed: %{public}s",
            FamilyName(v6), table, err.c_str());
        return false;
    }
    // Validation walk: a corrupt table fails here, its name in the error.
    FindUserChains(tableBlob, err);
    if (!err.empty()) {
        SANDBOX_LOGE("XtDrainage: %{public}s/%{public}s walk failed: %{public}s",
            FamilyName(v6), table, err.c_str());
        return false;
    }
    // The hook offsets must agree with the entries before anything reads
    // through them unguarded.
    if (!LayoutWithinTable(tableBlob)) {
        SANDBOX_LOGE("XtDrainage: %{public}s/%{public}s layout exceeds table",
            FamilyName(v6), table);
        return false;
    }
    layout.validHooks = tableBlob.validHooks;
    layout.numEntries = tableBlob.numEntries;
    if (memcpy_s(layout.hookEntry, sizeof(layout.hookEntry), tableBlob.hookEntry,
        sizeof(tableBlob.hookEntry)) != 0 ||
        memcpy_s(layout.underflow, sizeof(layout.underflow), tableBlob.underflow,
            sizeof(tableBlob.underflow)) != 0) {
        SANDBOX_LOGE("XtDrainage: %{public}s/%{public}s layout copy failed",
            FamilyName(v6), table);
        return false;
    }
    return true;
}

// Reads the table back and tells whether our chain is in it with the
// parameters we install. The legacy ABI has no generation check, so a
// foreign writer inside the GET..SET window is silently overwritten - the
// read-back cannot resurrect that, but it proves what landed is ours.
static bool InstallLanded(int fd, const XtDrainageSpec &spec)
{
    TableBlob tableBlob;
    XtTableLayout layout;
    if (!ReadTableForSpec(fd, spec, TableNameOf(spec), tableBlob, layout)) {
        return false;
    }
    ChainContent content;
    bool chainMatches = false;
    bool jumpMatches = false;
    if (!BuildChainContent(spec, content)) {
        return false;
    }
    return !ExistingRulesConflict(tableBlob, spec, content, chainMatches, jumpMatches) &&
        chainMatches && jumpMatches;
}

// The removal's counterpart of InstallLanded: tells whether our chain for
// the spec is still in the table. An unreadable table counts as present, so
// the caller retries rather than believes a removal it could not verify.
static bool ChainStillPresent(int fd, const XtDrainageSpec &spec)
{
    TableBlob tableBlob;
    XtTableLayout layout;
    if (!ReadTableForSpec(fd, spec, TableNameOf(spec), tableBlob, layout)) {
        return true;
    }
    std::string err;
    const auto spans = FindUserChains(tableBlob, err);
    if (!err.empty()) {
        return true;
    }
    ChainLocation loc;
    LocateChainAndSentinel(tableBlob, spans, ChainNameOf(spec), loc);
    return loc.haveChain;
}

// Read, assemble, commit; a commit refused because the table moved under the read is retried (COMMIT_ATTEMPTS).
static bool InstallOneTable(int fd, const XtDrainageSpec &spec)
{
    const char *table = TableNameOf(spec);
    if (table == nullptr || table[0] == '\0') {
        SANDBOX_LOGE("XtInstallDrainage: unknown rule kind");
        return false;
    }
    for (int attempt = 1; attempt <= COMMIT_ATTEMPTS; attempt++) {
        TableBlob tableBlob;
        XtTableLayout layout;
        if (!ReadTableForSpec(fd, spec, table, tableBlob, layout)) {
            return false;
        }
        ChainContent existingContent;
        bool chainMatches = false;
        bool jumpMatches = false;
        if (!BuildChainContent(spec, existingContent) ||
            ExistingRulesConflict(tableBlob, spec, existingContent, chainMatches, jumpMatches)) {
            return false;
        }
        if (chainMatches && jumpMatches) {
            return true;
        }
        XtTableLayout outLayout;
        const std::vector<uint8_t> out = XtAssembleMirror(tableBlob.bytes, layout, spec, outLayout);
        if (out.empty()) {
            return false;
        }
        const int refused = CommitReplace(fd, table, MakeTableBlob(out, spec.v6, outLayout),
            tableBlob.numEntries, attempt == COMMIT_ATTEMPTS);
        if (refused == 0) {
            if (InstallLanded(fd, spec)) {
                return true;
            }
            if (attempt == COMMIT_ATTEMPTS) {
                SANDBOX_LOGE("XtInstallDrainage: %{public}s/%{public}s did not survive the "
                    "commit", FamilyName(spec.v6), table);
                return false;
            }
            std::this_thread::sleep_for(std::chrono::microseconds(COMMIT_RETRY_PAUSE_US));
            continue;
        }
        if (attempt == COMMIT_ATTEMPTS || refused != EAGAIN) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::microseconds(COMMIT_RETRY_PAUSE_US));
    }
    return false;
}

static bool OpenXtSockets(int &fd4, int &fd6)
{
    fd4 = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
    fd6 = socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
    if (fd4 >= 0 && fd6 >= 0) {
        return true;
    }
    SANDBOX_LOGE("XtInstallDrainage: raw socket unavailable: %{public}s", strerror(errno));
    if (fd4 >= 0) {
        close(fd4);
        fd4 = -1;
    }
    if (fd6 >= 0) {
        close(fd6);
        fd6 = -1;
    }
    return false;
}

static bool RemoveOneTable(int fd, const XtDrainageSpec &spec)
{
    const bool v6 = spec.v6;
    const char *table = TableNameOf(spec);
    if (table == nullptr || table[0] == '\0') {
        SANDBOX_LOGE("XtRemoveDrainage: unknown rule kind");
        return false;
    }
    for (int attempt = 1; attempt <= COMMIT_ATTEMPTS; attempt++) {
        TableBlob tableBlob;
        XtTableLayout layout;
        if (!ReadTableForSpec(fd, spec, table, tableBlob, layout)) {
            return false;
        }
        std::vector<uint8_t> out;
        XtTableLayout outLayout;
        if (!XtRemoveMirror(tableBlob.bytes, layout, spec, out, outLayout)) {
            return false;
        }
        if (out == tableBlob.bytes) {
            return true;
        }
        const int refused = CommitReplace(fd, table, MakeTableBlob(out, v6, outLayout),
            tableBlob.numEntries, attempt == COMMIT_ATTEMPTS);
        if (refused == 0) {
            // The legacy ABI has no generation check: verify the chain is
            // really gone before believing the commit.
            if (!ChainStillPresent(fd, spec)) {
                return true;
            }
            if (attempt == COMMIT_ATTEMPTS) {
                SANDBOX_LOGE("XtRemoveDrainage: %{public}s/%{public}s chain survived the "
                    "commit", FamilyName(spec.v6), table);
                return false;
            }
            SANDBOX_LOGW("XtRemoveDrainage: %{public}s/%{public}s changed during the commit, "
                "re-reading (attempt %{public}d of %{public}d)",
                FamilyName(spec.v6), table, attempt, COMMIT_ATTEMPTS);
            std::this_thread::sleep_for(std::chrono::microseconds(COMMIT_RETRY_PAUSE_US));
            continue;
        }
        // See InstallOneTable: only a moved table (EAGAIN) is worth a retry.
        if (attempt == COMMIT_ATTEMPTS || refused != EAGAIN) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::microseconds(COMMIT_RETRY_PAUSE_US));
    }
    return false;
}

// The GET_ENTRIES / SET_REPLACE pair replaces the whole table, so two of
// our writers must not interleave: one byte per table in a lock file,
// held only for the pair.
constexpr const char *XT_TABLE_LOCK_FILE_NAME = "sandbox_xt_tables.lock";
constexpr int XT_TABLE_LOCK_TIMEOUT_MS = 5000;
constexpr int XT_TABLE_LOCK_RETRY_US = 10 * 1000;
constexpr off_t XT_TABLE_LOCK_NAT4 = 0;
constexpr off_t XT_TABLE_LOCK_FILTER4 = 1;
constexpr off_t XT_TABLE_LOCK_FILTER6 = 2;
constexpr mode_t XT_TABLE_LOCK_FILE_MODE = 0660;

static off_t XtTableLockByte(const XtDrainageSpec &spec)
{
    if (spec.v6) {
        return XT_TABLE_LOCK_FILTER6;
    }
    return std::strcmp(TableNameOf(spec), XT_TABLE_NAT) == 0 ?
        XT_TABLE_LOCK_NAT4 : XT_TABLE_LOCK_FILTER4;
}

static bool SetXtTableLock(int fd, off_t byte, short type)
{
    if (fd < 0) {
        errno = EBADF;
        return false;
    }
    struct flock lock = {};
    lock.l_type = type;
    lock.l_whence = SEEK_SET;
    lock.l_start = byte;
    lock.l_len = 1;
    return fcntl(fd, F_OFD_SETLK, &lock) == 0;
}

// Opens the table-lock file through the network lock directory; a sandbox
// that cannot serialise its transactions must not touch a table at all.
// Same trust domain as the pool lock file: a replaced file splits the
// table-byte ledger.
static int OpenXtTableLockFile(int lockDirFd)
{
    if (lockDirFd < 0) {
        errno = EBADF;
        return -1;
    }
    const int fd = openat(lockDirFd, XT_TABLE_LOCK_FILE_NAME,
        O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, XT_TABLE_LOCK_FILE_MODE);
    if (fd < 0) {
        SANDBOX_LOGE("open xtables table lock failed: %{public}s", strerror(errno));
        return -1;
    }
    (void)fchmod(fd, XT_TABLE_LOCK_FILE_MODE);
    // Like the pool lock file: a root-created file must be handed to the lock
    // directory's owner, or a non-root agent cannot open it O_RDWR at all.
    if (geteuid() == ROOT_UID) {
        struct stat dirStat = {};
        struct stat fileStat = {};
        if (fstat(lockDirFd, &dirStat) == 0 && fstat(fd, &fileStat) == 0 &&
            (fileStat.st_uid != dirStat.st_uid || fileStat.st_gid != dirStat.st_gid)) {
            (void)fchown(fd, dirStat.st_uid, dirStat.st_gid);
        }
    }
    SANDBOX_FDSAN_MARK(fd, SANDBOX_FDSAN_SITE_XT_TABLE_LOCK);
    return fd;
}

static bool AcquireXtTableLock(int fd, off_t byte)
{
    const auto deadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(XT_TABLE_LOCK_TIMEOUT_MS);
    int savedErr = 0;
    while (std::chrono::steady_clock::now() <= deadline) {
        if (SetXtTableLock(fd, byte, F_WRLCK)) {
            return true;
        }
        savedErr = errno;
        if (savedErr != EAGAIN && savedErr != EACCES) {
            SANDBOX_LOGE("lock xtables table failed: %{public}s", strerror(savedErr));
            return false;
        }
        std::this_thread::sleep_for(std::chrono::microseconds(XT_TABLE_LOCK_RETRY_US));
    }
    SANDBOX_LOGE("xtables table lock timed out after %{public}d ms", XT_TABLE_LOCK_TIMEOUT_MS);
    return false;
}

// Holds one table's byte for the duration of one GET/REPLACE transaction.
class XtTableLockGuard {
public:
    XtTableLockGuard(int lockFd, off_t byte) : lockFd_(lockFd), byte_(byte) {}
    ~XtTableLockGuard()
    {
        if (held_) {
            (void)SetXtTableLock(lockFd_, byte_, F_UNLCK);
        }
    }
    XtTableLockGuard(const XtTableLockGuard &) = delete;
    XtTableLockGuard &operator=(const XtTableLockGuard &) = delete;

    bool Acquire()
    {
        held_ = AcquireXtTableLock(lockFd_, byte_);
        return held_;
    }

private:
    int lockFd_ = -1;
    off_t byte_ = 0;
    bool held_ = false;
};

namespace {
// A raw xtables socket used for one drainage pass and closed on every path
// (P2-1.4).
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

private:
    int fd_ = -1;
};
} // namespace

bool XtRemoveDrainage(const std::string &vethPrefix, int lockDirFd)
{
    int fd4 = -1;
    int fd6 = -1;
    if (!OpenXtSockets(fd4, fd6)) {
        return false;
    }
    const ScopedRawFd sock4(fd4);
    const ScopedRawFd sock6(fd6);
    const int lockFd = OpenXtTableLockFile(lockDirFd);
    if (lockFd < 0) {
        return false;
    }
    XtDrainageSpec specs[DRAINAGE_TABLE_COUNT];
    MakeDrainageSpecs(vethPrefix, 0, specs);
    bool ok = true;
    for (size_t i = 0; i < DRAINAGE_TABLE_COUNT; i++) {
        XtTableLockGuard tableLock(lockFd, XtTableLockByte(specs[i]));
        if (!tableLock.Acquire() || !RemoveOneTable(specs[i].v6 ? fd6 : fd4, specs[i])) {
            ok = false;
        }
    }
    SANDBOX_FDSAN_CLOSE(lockFd, SANDBOX_FDSAN_SITE_XT_TABLE_LOCK);
    return ok;
}

bool XtInstallDrainage(const std::string &vethPrefix, uint16_t proxyPort, int lockDirFd)
{
    int fd4 = -1;
    int fd6 = -1;
    if (!OpenXtSockets(fd4, fd6)) {
        return false;
    }
    const ScopedRawFd sock4(fd4);
    const ScopedRawFd sock6(fd6);
    const int lockFd = OpenXtTableLockFile(lockDirFd);
    if (lockFd < 0) {
        return false;
    }
    XtDrainageSpec specs[DRAINAGE_TABLE_COUNT];
    MakeDrainageSpecs(vethPrefix, proxyPort, specs);
    bool ok = true;
    for (size_t i = 0; ok && i < DRAINAGE_TABLE_COUNT; i++) {
        XtTableLockGuard tableLock(lockFd, XtTableLockByte(specs[i]));
        ok = tableLock.Acquire() && InstallOneTable(specs[i].v6 ? fd6 : fd4, specs[i]);
    }
    SANDBOX_FDSAN_CLOSE(lockFd, SANDBOX_FDSAN_SITE_XT_TABLE_LOCK);
    return ok;
}
} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS
