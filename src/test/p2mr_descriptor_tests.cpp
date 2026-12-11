// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <key_io.h>
#include <outputtype.h>
#include <pubkey.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <test/data/p2mr_construction.json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <univalue.h>

#include <optional>
#include <string>
#include <vector>

// mr() descriptors for BIP 360 P2MR outputs. The argument is a script tree in
// the {A,B} notation of BIP 386, with no internal key. The construction
// vectors in p2mr_construction.json check the output independently for the
// trees a descriptor can write; the other cases build the expected root from
// the consensus hashing functions instead of TaprootBuilder.

BOOST_FIXTURE_TEST_SUITE(p2mr_descriptor_tests, BasicTestingSetup)

namespace {

const std::string KEY_A{"a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd"};
const std::string KEY_B{"669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0"};
const std::string XPUB{"xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL"};

//! Write a scriptTree node of the vector file in mr() tree notation. Returns
//! nullopt when a leaf isn't `<32 bytes> OP_CHECKSIG` at leaf version 0xc0,
//! the only leaf in these vectors that a descriptor can write, as pk().
std::optional<std::string> VectorTreeToDescriptor(const UniValue& node)
{
    if (node.isArray()) {
        BOOST_REQUIRE_EQUAL(node.size(), 2U);
        const auto left{VectorTreeToDescriptor(node[0])};
        const auto right{VectorTreeToDescriptor(node[1])};
        if (!left || !right) return std::nullopt;
        return "{" + *left + "," + *right + "}";
    }
    BOOST_REQUIRE(node.isObject());
    if (node["leafVersion"].getInt<int>() != TAPROOT_LEAF_TAPSCRIPT) return std::nullopt;
    const std::string script{node["script"].get_str()};
    // 0x20 <32 bytes> 0xac is `<xonly> OP_CHECKSIG`.
    if (script.size() != 2 * 34 || script.substr(0, 2) != "20" || script.substr(66) != "ac") return std::nullopt;
    return "pk(" + script.substr(2, 64) + ")";
}

//! Parse a descriptor that must give exactly one descriptor, and return the
//! scriptPubKey at position `pos`.
CScript ExpandOne(const std::string& desc_str, int pos = 0)
{
    FlatSigningProvider keys;
    std::string error;
    const auto descs{Parse(desc_str, keys, error)};
    BOOST_REQUIRE_MESSAGE(descs.size() == 1, desc_str + ": " + error);
    std::vector<CScript> scripts;
    FlatSigningProvider out;
    BOOST_REQUIRE(descs[0]->Expand(pos, keys, scripts, out));
    BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
    return scripts[0];
}

void CheckUnparsable(const std::string& desc_str, const std::string& expected_error)
{
    FlatSigningProvider keys;
    std::string error;
    const auto descs{Parse(desc_str, keys, error)};
    BOOST_CHECK_MESSAGE(descs.empty(), desc_str + ": parsed");
    BOOST_CHECK_EQUAL(error, expected_error);
}

CScript Leaf(const std::string& xonly_hex)
{
    return CScript() << ParseHex(xonly_hex) << OP_CHECKSIG;
}

CScript P2MRScript(const uint256& merkle_root)
{
    return CScript() << OP_2 << ToByteVector(merkle_root);
}

//! The x-only key at m/<branch>/<index> under XPUB, as hex.
std::string DerivedXOnly(unsigned int branch, unsigned int index)
{
    const CExtPubKey root{DecodeExtPubKey(XPUB)};
    BOOST_REQUIRE(root.pubkey.IsValid());
    CExtPubKey child, grandchild;
    BOOST_REQUIRE(root.Derive(child, branch));
    BOOST_REQUIRE(child.Derive(grandchild, index));
    return HexStr(XOnlyPubKey{grandchild.pubkey});
}

} // namespace

BOOST_AUTO_TEST_CASE(mr_construction_vectors)
{
    // Not read_json(): the file carries a top-level object, not an array.
    UniValue root;
    BOOST_REQUIRE(root.read(json_tests::p2mr_construction));
    const UniValue& tvs{root["test_vectors"]};
    BOOST_REQUIRE_EQUAL(tvs.size(), 9U);

    size_t matched{0}, unwritable{0};
    for (size_t i{0}; i < tvs.size(); ++i) {
        const UniValue& tv{tvs[i]};
        const std::string id{tv["id"].get_str()};
        const UniValue& given{tv["given"]};
        const UniValue& expected{tv["expected"]};
        if (expected.exists("error")) continue;

        const std::string tree_key{given.exists("scriptTree") ? "scriptTree" : "script_tree"};
        const auto tree{VectorTreeToDescriptor(given[tree_key])};
        if (!tree) {
            // Raw leaves, other leaf versions and scripts outside miniscript
            // have no descriptor form in BIP 386's tree notation.
            ++unwritable;
            continue;
        }
        const std::string desc{"mr(" + *tree + ")"};
        const CScript spk{ExpandOne(desc)};
        BOOST_CHECK_MESSAGE(HexStr(spk) == expected["scriptPubKey"].get_str(), id + ": scriptPubKey");
        CTxDestination dest;
        BOOST_REQUIRE_MESSAGE(ExtractDestination(spk, dest), id + ": destination");
        BOOST_CHECK_MESSAGE(EncodeDestination(dest) == expected["bip350Address"].get_str(), id + ": address");
        ++matched;
    }
    // The counts are fixed at the pinned vector commit, so a change in the
    // file shows up here instead of silently skipping more vectors.
    BOOST_CHECK_EQUAL(matched, 4U);
    BOOST_CHECK_EQUAL(unwritable, 3U);
}

BOOST_AUTO_TEST_CASE(mr_root)
{
    // The witness program is the BIP 341 Merkle root itself: no internal key
    // and no tweak.
    const uint256 leaf_a{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, Leaf(KEY_A))};
    const uint256 leaf_b{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, Leaf(KEY_B))};
    const CScript want{P2MRScript(ComputeTapbranchHash(leaf_a, leaf_b))};
    BOOST_CHECK(ExpandOne("mr({pk(" + KEY_A + "),pk(" + KEY_B + ")})") == want);
    // Branches are sorted when hashed, as in BIP 341, so the order inside a
    // pair doesn't change the output.
    BOOST_CHECK(ExpandOne("mr({pk(" + KEY_B + "),pk(" + KEY_A + ")})") == want);

    // A deeper tree: {A,{B,A}} hashes the inner pair first.
    const uint256 inner{ComputeTapbranchHash(leaf_b, leaf_a)};
    BOOST_CHECK(ExpandOne("mr({pk(" + KEY_A + "),{pk(" + KEY_B + "),pk(" + KEY_A + ")}})") == P2MRScript(ComputeTapbranchHash(leaf_a, inner)));

    // A single leaf is a depth-zero tree, and its leaf hash is the root, as in
    // BIP 341.
    BOOST_CHECK(ExpandOne("mr(pk(" + KEY_A + "))") == P2MRScript(leaf_a));
}

BOOST_AUTO_TEST_CASE(mr_ranged)
{
    const std::string desc_str{"mr({pk(" + XPUB + "/0/*),pk(" + XPUB + "/1/*)})"};
    FlatSigningProvider keys;
    std::string error;
    const auto descs{Parse(desc_str, keys, error)};
    BOOST_REQUIRE_MESSAGE(descs.size() == 1, error);
    const auto& desc{descs[0]};
    BOOST_CHECK(desc->IsRange());
    BOOST_CHECK(desc->GetOutputType() == OutputType::BECH32M);
    // The printer writes the tree back the way the parser read it.
    const std::string printed{desc->ToString()};
    BOOST_CHECK_EQUAL(printed.substr(0, printed.find('#')), desc_str);

    for (unsigned int pos{0}; pos < 3; ++pos) {
        std::vector<CScript> scripts;
        FlatSigningProvider out;
        BOOST_REQUIRE(desc->Expand(pos, keys, scripts, out));
        BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
        const uint256 leaf_0{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, Leaf(DerivedXOnly(0, pos)))};
        const uint256 leaf_1{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, Leaf(DerivedXOnly(1, pos)))};
        BOOST_CHECK(scripts[0] == P2MRScript(ComputeTapbranchHash(leaf_0, leaf_1)));
    }

    // A multipath key gives one descriptor per path, as in tr().
    const auto multi{Parse("mr({pk(" + XPUB + "/<0;1>/*),pk(" + XPUB + "/2/*)})", keys, error)};
    BOOST_CHECK_EQUAL(multi.size(), 2U);

    // Tuples in two leaves are taken in lockstep, as BIP 389 says, so the
    // first descriptor gets paths 0 and 3 and the second gets 1 and 4.
    const auto paired{Parse("mr({pk(" + XPUB + "/<0;1>/*),pk(" + XPUB + "/<3;4>/*)})", keys, error)};
    BOOST_REQUIRE_MESSAGE(paired.size() == 2, error);
    for (unsigned int i{0}; i < 2; ++i) {
        for (unsigned int pos{0}; pos < 3; ++pos) {
            std::vector<CScript> scripts;
            FlatSigningProvider out;
            BOOST_REQUIRE(paired[i]->Expand(pos, keys, scripts, out));
            BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
            const uint256 leaf_0{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, Leaf(DerivedXOnly(i, pos)))};
            const uint256 leaf_1{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, Leaf(DerivedXOnly(3 + i, pos)))};
            BOOST_CHECK(scripts[0] == P2MRScript(ComputeTapbranchHash(leaf_0, leaf_1)));
        }
    }
}

BOOST_AUTO_TEST_CASE(mr_parse_errors)
{
    const std::string a{"pk(" + KEY_A + ")"};
    const std::string b{"pk(" + KEY_B + ")"};
    CheckUnparsable("mr()", "mr(): expected a script tree");
    // A key on its own isn't a tree, even though mr(pk(KEY)) is.
    CheckUnparsable("mr(" + KEY_A + ")", "'" + KEY_A + "' is not a valid descriptor function");
    CheckUnparsable("mr({" + a + "})", "mr(): expected ',' after script expression");
    CheckUnparsable("mr({" + a + "," + b + "}," + a + ")", "mr(): expected ')' after script expression");
    CheckUnparsable("mr(" + std::string(129, '{') + a + ")", "mr() supports at most 128 nesting levels");
    CheckUnparsable("sh(mr({" + a + "," + b + "}))", "Can only have mr at top level");
    CheckUnparsable("tr(" + KEY_A + ",mr({" + a + "," + b + "}))", "Can only have mr at top level");
    // BIP 389 needs the tuples of a descriptor to have the same length.
    CheckUnparsable("mr({pk(" + XPUB + "/<0;1>/*),pk(" + XPUB + "/<3;4;5>/*)})", "mr(): Multipath subscripts have mismatched lengths");
    // BIP 390 allows musig() in tr(), rawtr() and sp() only.
    const std::string musig{"musig(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659)"};
    CheckUnparsable("mr({pk(" + musig + ")," + b + "})", "musig() is only allowed in tr() and rawtr()");
    CheckUnparsable("mr({" + a + ",and_v(v:pk(" + musig + "),older(144))})", "musig() is only allowed in tr() and rawtr()");
}

BOOST_AUTO_TEST_SUITE_END()
