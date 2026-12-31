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

#ifndef CLAW_SANDBOX_NET_H
#define CLAW_SANDBOX_NET_H

#include <array>
#include <cstdint>
#include <map>
#include <string>
#include <sys/types.h>

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

constexpr const char *NETWORK_PROXY_LOOPBACK_IP = "127.0.0.1";

// The proxy runs without capabilities, so it cannot bind a privileged port:
// the policy parser and the bring-up path share this one floor.
constexpr uint16_t MIN_UNPRIVILEGED_PORT = 1024;

// Lock files created by root are handed to the lock directory's owner, so
// every agent can lock its own byte in them.
constexpr uid_t ROOT_UID = 0;

// A link-layer address, the length of the veth ends' MAC.
constexpr size_t MAC_ADDR_LEN = 6;

// The loopback proxy endpoint, host byte order, and the prefix length that
// pins it. The route-shape checks and the xtables INPUT pass rules both match
// on these, so one definition keeps the two in step.
constexpr uint32_t SANDBOX_LOOPBACK_V4 = 0x7F000001u;  // 127.0.0.1
constexpr uint8_t SANDBOX_LOOPBACK_PREFIX_LEN = 32;

// The sandbox IPv4 pool, host byte order. One definition for the policy
// validation, the route-shape checks and the xtables rules, so the three
// cannot drift apart.
constexpr uint32_t SANDBOX_IPV4_ADDR_BITS = 32;
constexpr uint8_t SANDBOX_NETWORK_PREFIX_LEN = 16;
constexpr uint32_t SANDBOX_NETWORK_V4 = 0x0A960000u;  // 10.150.0.0
constexpr uint32_t SANDBOX_NETWORK_NETMASK =
    SANDBOX_NETWORK_PREFIX_LEN >= SANDBOX_IPV4_ADDR_BITS ? 0xFFFFFFFFu :
    (0xFFFFFFFFu << (SANDBOX_IPV4_ADDR_BITS - SANDBOX_NETWORK_PREFIX_LEN));
static_assert((SANDBOX_NETWORK_V4 & SANDBOX_NETWORK_NETMASK) == SANDBOX_NETWORK_V4,
    "the sandbox network base must carry no bits outside its prefix");

// The pool is cut into /30 subnets: two host bits per subnet, the rest of
// the /16 is the subnet index. The task end is the ".2" of its /30 and the
// gateway is the ".1".
constexpr uint32_t SANDBOX_SLASH30_HOST_BITS = 2;
constexpr uint32_t SANDBOX_SLASH30_HOST_MASK = (1u << SANDBOX_SLASH30_HOST_BITS) - 1;
constexpr uint32_t SANDBOX_SLASH30_USABLE_HOST = 0x2u;
constexpr uint32_t SANDBOX_SLASH30_GATEWAY_HOST = 0x1u;
constexpr uint32_t SANDBOX_POOL_HOST_BITS =
    SANDBOX_IPV4_ADDR_BITS - SANDBOX_NETWORK_PREFIX_LEN - SANDBOX_SLASH30_HOST_BITS;
constexpr uint32_t SANDBOX_POOL_SUBNETS = 1u << SANDBOX_POOL_HOST_BITS;
// The contract with the agent: it may issue the first 2048 subnets (the
// pool's /19); every subnet above is the sandbox's own allocation range.
constexpr uint32_t SANDBOX_AGENT_POOL_SUBNETS = 2048;
constexpr uint32_t SANDBOX_AUTO_POOL_SUBNETS = SANDBOX_POOL_SUBNETS - SANDBOX_AGENT_POOL_SUBNETS;
constexpr uint32_t SANDBOX_AGENT_POOL_HOST_LIMIT =
    SANDBOX_AGENT_POOL_SUBNETS << SANDBOX_SLASH30_HOST_BITS;
static_assert(SANDBOX_AGENT_POOL_SUBNETS < SANDBOX_POOL_SUBNETS,
    "the agent-issued mark range must leave subnets for sandbox allocation");

// The subnet index of an address inside the pool.
constexpr uint32_t SandboxSubnetIndex(uint32_t host)
{
    return (host & ~SANDBOX_NETWORK_NETMASK) >> SANDBOX_SLASH30_HOST_BITS;
}

/*
 * The pool file is a two-region lease ledger: region 1, one byte per
 * subnet, is the exclusive /30 lease; region 2, one byte per proxy port,
 * is the shared port lease. The regions must not overlap: the subnet
 * region is exactly [0, POOL_SUBNETS).
 */
constexpr uint32_t SANDBOX_PORT_LOCK_BASE = SANDBOX_POOL_SUBNETS;
static_assert(SANDBOX_PORT_LOCK_BASE >= SANDBOX_POOL_SUBNETS,
    "the port lease region must not overlap the subnet lease region");

constexpr uint32_t SandboxPortLockOffset(uint16_t port)
{
    return SANDBOX_PORT_LOCK_BASE + port;
}

// Whether the address is a mark the agent may issue: inside the pool's
// agent range and the ".2" of its /30. The policy parser and the
// bring-up path share this one predicate so the two cannot drift apart.
constexpr bool IsAgentIssuableMark(uint32_t host)
{
    return (host & SANDBOX_NETWORK_NETMASK) == SANDBOX_NETWORK_V4 &&
        (host & ~SANDBOX_NETWORK_NETMASK) < SANDBOX_AGENT_POOL_HOST_LIMIT &&
        (host & SANDBOX_SLASH30_HOST_MASK) == SANDBOX_SLASH30_USABLE_HOST;
}

enum class NetnsState {
    UNKNOWN = 0,  // no netns position tracked (no network session ran)
    HOST,         // process is in the host netns
    SANDBOX,      // process is in the sandbox netns
};

struct NetworkResources {
    bool active = false;                            // network bring-up completed and not torn down
    bool defaultRouteConfigured = false;            // sandbox default route installed
    bool vethCreated = false;                       // veth pair exists
    bool hostBackRouteInstalled = false;            // host-side /32 return route was installed
    uint8_t taskPrefixLen = 0;                      // sandbox-side prefix length (30)
    uint16_t proxyPort = 0;                         // port of the loopback proxy endpoint

    NetnsState netnsState = NetnsState::UNKNOWN;    // which netns the process is in
    uint32_t vethHostIfIndex = 0;                   // host veth end ifindex (runtime only)
    uint32_t hostBackRouteTable = 0;                // the table the /32 went into (runtime only)
    std::string sbxMark;                            // the sandbox's 10.150.0.0/16 /30 host address
    int subnetLeaseFd = -1;                         // pool lock fd holding this /30's lease
    std::string taskGatewayIP;                      // gateway of the sandbox-side /30
    std::string vethHost;                           // host-side veth end name
    std::string vethTask;                           // sandbox-side veth end name
    std::string drainagePrefix;                     // prefix namespacing the drainage rules
    std::array<uint8_t, MAC_ADDR_LEN> vethHostMac = {};  // host-side veth MAC, read after creation
    std::array<uint8_t, MAC_ADDR_LEN> vethTaskMac = {};  // sandbox-side veth MAC, read in the sandbox
};

// Writes the proxy variables of a brought-up network into the sandbox
// environment; a network that was not brought up writes nothing.
void ApplyNetworkProxyEnv(std::map<std::string, std::string> &env, const NetworkResources &resources);

} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS

#endif // CLAW_SANDBOX_NET_H
