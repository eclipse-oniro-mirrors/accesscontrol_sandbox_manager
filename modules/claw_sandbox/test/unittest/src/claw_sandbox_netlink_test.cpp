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

#include "claw_sandbox_netlink_test.h"
#include "network/sandbox_netlink.h"

#include <cstdint>
#include <vector>

#include <linux/netlink.h>
#include <linux/rtnetlink.h>

using namespace testing::ext;

namespace OHOS {
namespace AccessControl {
namespace SANDBOX {

namespace {
// A message type and attribute types the builder tests encode with - any
// legal value pins the encoding, these spell the wire fields' meaning.
constexpr uint16_t TEST_MSG_TYPE = RTM_NEWLINK;
constexpr uint16_t TEST_ATTR_U32 = 3;
constexpr uint16_t TEST_ATTR_STR = 5;
constexpr uint16_t TEST_ATTR_NESTED = 18;
constexpr uint16_t TEST_ATTR_INNER = 1;
constexpr uint16_t TEST_ATTR_BLOB = 2;
// NlBuilder's default starting sequence: a fresh builder's first message
// carries seq 1, and each NewMsg increments.
constexpr uint32_t TEST_SEQ_DEFAULT_BASE = 1;
constexpr uint32_t TEST_SEQ_MSGS = 3;
// Wire sizes the layout assertions pin: a u32 attribute is header + 4; the
// "ab" string attribute pads its 3 payload bytes to 4; a nested attribute
// wrapping one u32 attribute is header + that whole attribute.
constexpr size_t U32_ATTR_WIRE_SIZE = NLA_HDRLEN + sizeof(uint32_t);
constexpr size_t STR_ATTR_WIRE_SIZE = 8;
constexpr size_t NESTED_WIRE_SIZE = NLA_HDRLEN + U32_ATTR_WIRE_SIZE;
// The NLA_F_NESTED bit's high byte, where a little-endian u16 type carries it.
constexpr uint8_t NLA_NESTED_HI = static_cast<uint8_t>(NLA_F_NESTED >> 8);
// A u16's high byte sits one byte-width up.
constexpr int U16_HIGH_SHIFT = 8;
// Where an nlattr's type field starts within its header.
constexpr size_t NLA_TYPE_OFF = offsetof(struct nlattr, nla_type);
// Distinct marker payloads, so the two attributes cannot be confused.
constexpr uint32_t TEST_PAYLOAD_A = 7;
constexpr uint32_t TEST_PAYLOAD_B = 8;
} // namespace

void ClawSandboxNetlinkTest::SetUpTestCase() {}
void ClawSandboxNetlinkTest::TearDownTestCase() {}
void ClawSandboxNetlinkTest::SetUp() {}
void ClawSandboxNetlinkTest::TearDown() {}

/**
 * @tc.name: NlBuilder001
 * @tc.desc: Attribute encoding basics - u32 attributes are 8 bytes, string
 *           attributes pad to 4-byte alignment, FinishMsg stamps
 *           nlmsg_len over header plus payload
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxNetlinkTest, NlBuilder001, TestSize.Level0)
{
    NlBuilder builder;
    builder.NewMsg(TEST_MSG_TYPE, NLM_F_REQUEST | NLM_F_ACK);
    builder.PutAttrU32(TEST_ATTR_U32, 0x01020304);
    builder.PutAttrStrZ(TEST_ATTR_STR, "ab");  // 2 bytes + NUL, padded to 8
    builder.FinishMsg();

    const std::vector<uint8_t> buf = std::move(builder.Take());
    ASSERT_EQ(NLMSG_HDRLEN + U32_ATTR_WIRE_SIZE + STR_ATTR_WIRE_SIZE, buf.size());
    const nlmsghdr *hdr = reinterpret_cast<const nlmsghdr *>(buf.data());
    EXPECT_EQ(static_cast<uint32_t>(NLMSG_HDRLEN + U32_ATTR_WIRE_SIZE + STR_ATTR_WIRE_SIZE),
        hdr->nlmsg_len);
    EXPECT_EQ(TEST_MSG_TYPE, hdr->nlmsg_type);
    // The u32 attribute sits at 16 (nlmsghdr) + 4 (nlattr): its native-order
    // (little-endian here) payload reads least-significant byte first.
    const size_t u32Payload = NLMSG_HDRLEN + NLA_HDRLEN;
    ASSERT_EQ(0x04, buf[u32Payload + 0]);
    ASSERT_EQ(0x03, buf[u32Payload + 1]);
    ASSERT_EQ(0x02, buf[u32Payload + 2]);
    ASSERT_EQ(0x01, buf[u32Payload + 3]);
}

/**
 * @tc.name: NlBuilder002
 * @tc.desc: Nested attributes carry the total length of their payload and
 *           the NLA_F_NESTED bit; BeginBlob omits the bit for the layouts
 *           (the veth peer blob) whose reference producer does
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxNetlinkTest, NlBuilder002, TestSize.Level0)
{
    NlBuilder builder;
    builder.NewMsg(TEST_MSG_TYPE, NLM_F_REQUEST);
    const size_t nested = builder.BeginNested(TEST_ATTR_NESTED);
    builder.PutAttrU32(TEST_ATTR_INNER, TEST_PAYLOAD_A);
    builder.FinishNested(nested);
    const size_t blob = builder.BeginBlob(TEST_ATTR_BLOB);
    builder.PutAttrU32(TEST_ATTR_INNER, TEST_PAYLOAD_B);
    builder.FinishNested(blob);
    builder.FinishMsg();

    const std::vector<uint8_t> buf = std::move(builder.Take());
    // nlmsghdr(16) + nested(4+8) + blob(4+8) = 40
    ASSERT_EQ(NLMSG_HDRLEN + NESTED_WIRE_SIZE + NESTED_WIRE_SIZE, buf.size());
    const uint8_t *nestedAttr = buf.data() + NLMSG_HDRLEN;
    EXPECT_EQ(NESTED_WIRE_SIZE, static_cast<size_t>(nestedAttr[0] | (nestedAttr[1] << U16_HIGH_SHIFT)));
    // nla_type is little-endian u16: the bare type sits in the low byte,
    // the NLA_F_NESTED bit (0x8000) in the high one.
    EXPECT_EQ(TEST_ATTR_NESTED, nestedAttr[NLA_TYPE_OFF]);
    EXPECT_EQ(NLA_NESTED_HI, nestedAttr[NLA_TYPE_OFF + 1] & NLA_NESTED_HI);
    const uint8_t *blobAttr = buf.data() + NLMSG_HDRLEN + NESTED_WIRE_SIZE;
    EXPECT_EQ(NESTED_WIRE_SIZE, static_cast<size_t>(blobAttr[0] | (blobAttr[1] << U16_HIGH_SHIFT)));
    EXPECT_EQ(TEST_ATTR_BLOB, blobAttr[NLA_TYPE_OFF]);
    EXPECT_EQ(0, blobAttr[3] & NLA_NESTED_HI);  // NLA_F_NESTED absent
}

/**
 * @tc.name: NlBuilder003
 * @tc.desc: Sequence numbers start at the builder's default base and
 *           increment per message, so a batch is byte-deterministic
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxNetlinkTest, NlBuilder003, TestSize.Level0)
{
    NlBuilder builder;
    for (uint32_t i = 0; i < TEST_SEQ_MSGS; i++) {
        builder.NewMsg(TEST_MSG_TYPE, NLM_F_REQUEST);
        builder.FinishMsg();
    }
    const std::vector<uint8_t> buf = std::move(builder.Take());
    const nlmsghdr *hdr = reinterpret_cast<const nlmsghdr *>(buf.data());
    uint32_t left = static_cast<uint32_t>(buf.size());
    uint32_t expect = TEST_SEQ_DEFAULT_BASE;
    while (NLMSG_OK(hdr, left)) {
        EXPECT_EQ(expect, hdr->nlmsg_seq);
        expect++;
        hdr = NLMSG_NEXT(hdr, left);
    }
}

/**
 * @tc.name: NlAttrView001
 * @tc.desc: The attribute walker steps in stream order and stops on a
 *           malformed length instead of guessing
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawSandboxNetlinkTest, NlAttrView001, TestSize.Level0)
{
    NlBuilder builder;
    builder.NewMsg(TEST_MSG_TYPE, NLM_F_REQUEST);
    builder.PutAttrU32(TEST_ATTR_INNER, 0xAABBCCDD);
    builder.PutAttrU32(TEST_ATTR_BLOB, 0x11223344);
    builder.FinishMsg();
    const std::vector<uint8_t> buf = std::move(builder.Take());
    const uint8_t *payload = buf.data() + NLMSG_HDRLEN;

    NlAttrView view(payload, buf.size() - NLMSG_HDRLEN);
    uint16_t type = 0;
    size_t len = 0;
    ASSERT_NE(nullptr, view.Next(type, len));
    EXPECT_EQ(TEST_ATTR_INNER, type);
    EXPECT_EQ(sizeof(uint32_t), len);
    ASSERT_NE(nullptr, view.Next(type, len));
    EXPECT_EQ(TEST_ATTR_BLOB, type);
    EXPECT_EQ(nullptr, view.Next(type, len));  // exhausted

    // A truncated stream (claimed length beyond the buffer) reports nothing.
    NlAttrView truncated(payload, NLA_HDRLEN + sizeof(uint16_t));
    EXPECT_EQ(nullptr, truncated.Next(type, len));
}

} // namespace SANDBOX
} // namespace AccessControl
} // namespace OHOS
