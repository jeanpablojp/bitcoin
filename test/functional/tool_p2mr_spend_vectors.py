#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Generate BIP 360 P2MR spend-path test vectors (p2mr_spending.json).

Deterministic: private keys are sha256("p2mr_spending/key/<n>"), prevout
txids are sha256("p2mr_spending/prevout/<n>"), and signatures use BIP 340
signing with an all-zero aux. Running this tool twice produces identical
output. The schema mirrors bip-0341/wallet-test-vectors.json, adapted to
an output type whose only spend path is the script path.

Two trees published in p2mr_construction.json (pinned upstream commit)
are reused, so the construction and spending files cross-check each
other:
 - p2mr_different_version_leaves: spent through its 0xfa leaf, which is
   an unknown leaf version and therefore unencumbered.
 - p2mr_single_leaf_script_tree: a depth-0 tree. Its unsigned witness is
   the invalid case p2mr_spend_depth_zero_missing_signature, since a
   depth-0 leaf runs its script (bips#2388 reverted the anyone-can-spend
   rule of v0.12.0). The first group spends a depth-0 CHECKSIG leaf of
   its own, with a signature.

A second transaction signs with the five hash types the first one does
not use: SIGHASH_NONE, SIGHASH_SINGLE and the three ANYONECANPAY forms.

A third transaction spends a 0xfa leaf whose script is OP_RETURN, at
depth 1, so the spend is valid only if the leaf is not executed.

A fourth transaction spends a depth-0 tree whose only leaf is that 0xfa
OP_RETURN leaf, with an annex, three witness elements in all, so the
annex has to come off before the control block is read.

Every invalid case gives txinIndex and utxosSpent, as the valid groups
do. That is version 2 of the file: version 1 gave a single utxoSpent,
which cannot describe a transaction with more than one input.

Two invalid cases sign input 1 of a two-input, one-output transaction
with SIGHASH_SINGLE and SIGHASH_SINGLE|ANYONECANPAY. There is no output
1, which BIP 341 fails. They are the only invalid cases with more than
one input.

Usage: test/functional/tool_p2mr_spend_vectors.py [output.json]
"""

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_framework.key import compute_xonly_pubkey, sign_schnorr
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    uint256_from_str,
)
from test_framework.script import (
    ANNEX_TAG,
    BIP341_sha_amounts,
    BIP341_sha_outputs,
    BIP341_sha_prevouts,
    BIP341_sha_scriptpubkeys,
    BIP341_sha_sequences,
    CScript,
    LEAF_VERSION_TAPSCRIPT,
    OP_2,
    OP_CHECKSIG,
    TaggedHash,
    TaprootSignatureMsg,
    ser_string,
)

SIGHASH_DEFAULT = 0
SIGHASH_ALL = 1
SIGHASH_NONE = 2
SIGHASH_SINGLE = 3
SIGHASH_ANYONECANPAY = 0x80


def sha256(b):
    return hashlib.sha256(b).digest()


def privkey(n):
    return sha256(f"p2mr_spending/key/{n}".encode())


def prevout_txid(n):
    return sha256(f"p2mr_spending/prevout/{n}".encode())


def tapleaf_hash(script, version=LEAF_VERSION_TAPSCRIPT):
    return TaggedHash("TapLeaf", bytes([version]) + ser_string(script))


def tapbranch_hash(a, b):
    return TaggedHash("TapBranch", b"".join(sorted([a, b])))


class Tree:
    """Merkle tree over a nested scriptTree structure, BIP 360 hashing.

    `node` is either a leaf dict {"id", "script", "leafVersion"} or a
    two-element list of nodes, exactly as in p2mr_construction.json.
    Each leaf's Merkle path is collected closest-sibling first, which is
    the control block order.
    """

    def __init__(self, node):
        self.leaves = []
        self.merkle_root = self._walk(node)

    def _walk(self, node):
        if isinstance(node, list):
            assert len(node) == 2
            start = len(self.leaves)
            left = self._walk(node[0])
            mid = len(self.leaves)
            right = self._walk(node[1])
            for leaf in self.leaves[start:mid]:
                leaf["path"].append(right)
            for leaf in self.leaves[mid:]:
                leaf["path"].append(left)
            return tapbranch_hash(left, right)
        script = bytes.fromhex(node["script"])
        # Required, not defaulted: the C++ reader rejects a leaf without a
        # version, and the generator must not emit what the reader refuses.
        version = node["leafVersion"]
        self.leaves.append({"id": node["id"], "script": script,
                            "version": version, "path": []})
        return tapleaf_hash(script, version)

    def _leaf(self, leaf_id):
        for leaf in self.leaves:
            if leaf["id"] == leaf_id:
                return leaf
        raise KeyError(leaf_id)

    def control_block(self, leaf_id):
        leaf = self._leaf(leaf_id)
        return bytes([leaf["version"] | 1]) + b"".join(leaf["path"])

    def leaf_script(self, leaf_id):
        leaf = self._leaf(leaf_id)
        return leaf["script"], leaf["version"]

    @property
    def script_pubkey(self):
        return CScript([OP_2, self.merkle_root])


def checksig_leaf(leaf_id, key):
    x = compute_xonly_pubkey(key)[0]
    return {"id": leaf_id, "script": CScript([x, OP_CHECKSIG]).hex(),
            "leafVersion": LEAF_VERSION_TAPSCRIPT}


def load_construction_vector(vector_id):
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "..", "..", "src", "test", "data",
                        "p2mr_construction.json")
    with open(path) as f:
        data = json.load(f)
    for v in data["test_vectors"]:
        if v["id"] == vector_id:
            return v
    raise KeyError(vector_id)


def build_tx(n_inputs, outputs, first=0, sequences=None):
    # Input i spends prevout first + i, at the output index of that number.
    if sequences is None:
        sequences = [0xfffffffd] * n_inputs
    tx = CTransaction()
    tx.version = 2
    tx.nLockTime = 0
    tx.vin = [CTxIn(COutPoint(uint256_from_str(prevout_txid(first + i)),
                              first + i), b"", sequences[i])
              for i in range(n_inputs)]
    tx.vout = [CTxOut(amount, script) for amount, script in outputs]
    tx.wit.vtxinwit = [CTxInWitness() for _ in range(n_inputs)]
    return tx


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "..", "..", "src", "test", "data", "p2mr_spending.json")

    # ---- trees ------------------------------------------------------------
    key = [privkey(n) for n in range(5)]

    two_leaf = [checksig_leaf(0, key[0]), checksig_leaf(1, key[1])]
    three_leaf = [checksig_leaf(0, key[2]),
                  [checksig_leaf(1, key[3]), checksig_leaf(2, key[0])]]

    t_two = Tree(two_leaf)
    t_three = Tree(three_leaf)

    single_vec = load_construction_vector("p2mr_single_leaf_script_tree")
    single_tree = single_vec["given"]["scriptTree"]
    t_single = Tree(single_tree)
    mixed_vec = load_construction_vector("p2mr_different_version_leaves")
    mixed_tree = mixed_vec["given"]["scriptTree"]
    t_mixed = Tree(mixed_tree)

    # A depth-0 tree whose CHECKSIG leaf is under key 4. The leaf carries an
    # "asm" field like the trees of p2mr_construction.json.
    x4 = compute_xonly_pubkey(key[4])[0]
    depth_zero = {"id": 0, "script": CScript([x4, OP_CHECKSIG]).hex(),
                  "asm": f"{x4.hex()} OP_CHECKSIG",
                  "leafVersion": LEAF_VERSION_TAPSCRIPT}
    t_depth_zero = Tree(depth_zero)

    # Leaf 0 has the unknown version 0xfa and the script OP_RETURN, which
    # fails if executed. The sibling keeps leaf 0 at depth 1, from when a
    # depth-0 spend skipped execution whatever the leaf version (v0.12.0).
    unknown_leaf = [{"id": 0, "script": "6a", "leafVersion": 0xfa},
                    checksig_leaf(1, key[1])]
    t_unknown = Tree(unknown_leaf)

    # A comb-shaped tree whose deepest leaf sits at depth 128: its control
    # block is 1 + 32*128 = 4097 bytes, the maximum. Pins the accepting
    # side of the depth limit. The rejecting side is the same tree one
    # level deeper, in p2mr_spend_control_block_too_deep.
    deep_tree = checksig_leaf(0, key[2])
    for n in range(1, 129):
        deep_tree = [deep_tree,
                     {"id": n, "script": "51", "leafVersion": LEAF_VERSION_TAPSCRIPT}]
    t_deep = Tree(deep_tree)
    assert len(t_deep.control_block(0)) == 1 + 32 * 128

    # The reused trees must reproduce their published construction vectors.
    assert t_single.merkle_root.hex() == single_vec["intermediary"]["merkleRoot"]
    assert t_mixed.merkle_root.hex() == mixed_vec["intermediary"]["merkleRoot"]
    assert (t_mixed.control_block(1).hex()
            == mixed_vec["expected"]["scriptPathControlBlocks"][1])

    # ---- the valid spending groups -----------------------------------------
    # The first: one tx, six inputs. The four that sign use SIGHASH_DEFAULT
    # or SIGHASH_ALL.
    spends = [
        # (tree, tree_json, leaf_id, key or None, hash_type, annex, comment)
        (t_two, two_leaf, 0, key[0], SIGHASH_DEFAULT, None,
         "two-leaf tree, depth-1 leaf, SIGHASH_DEFAULT"),
        (t_three, three_leaf, 1, key[3], SIGHASH_ALL, None,
         "three-leaf tree, depth-2 leaf, SIGHASH_ALL"),
        (t_two, two_leaf, 1, key[1], SIGHASH_DEFAULT,
         bytes([ANNEX_TAG]) + b"p2mr annex",
         "annex present: last witness element, covered by the signature"),
        (t_depth_zero, depth_zero, 0, key[4], SIGHASH_DEFAULT, None,
         "depth-0 CHECKSIG leaf: Script executes and verifies a "
         "SIGHASH_DEFAULT signature"),
        (t_mixed, mixed_tree, 1, None, None, None,
         "p2mr_different_version_leaves through the 0xfa leaf: unknown "
         "leaf versions are unencumbered"),
        (t_deep, deep_tree, 0, key[2], SIGHASH_DEFAULT, None,
         "depth-128 leaf: the control block is exactly the maximum "
         "1 + 32*128 bytes"),
    ]

    # The second: one tx, five inputs, one per hash type the first does not
    # use, in the order of BIP 341's key path vectors. SINGLE|ANYONECANPAY
    # sits at input 1, where it signs output 1 rather than output 0, and
    # every input has its own nSequence, so the ANYONECANPAY forms commit to
    # a value no other input shares. The leaves are the five checksig leaves
    # of the two-leaf and three-leaf trees.
    hash_type_spends = [
        (t_two, two_leaf, 0, key[0], SIGHASH_SINGLE, None,
         "two-leaf tree, depth-1 leaf, SIGHASH_SINGLE: commits to output 0, "
         "the one at its own index"),
        (t_three, three_leaf, 1, key[3], SIGHASH_SINGLE | SIGHASH_ANYONECANPAY,
         None,
         "three-leaf tree, depth-2 leaf, SIGHASH_SINGLE|ANYONECANPAY: "
         "commits to output 1 and to this input alone"),
        (t_two, two_leaf, 1, key[1], SIGHASH_NONE, None,
         "two-leaf tree, depth-1 leaf, SIGHASH_NONE: commits to no output"),
        (t_three, three_leaf, 0, key[2], SIGHASH_NONE | SIGHASH_ANYONECANPAY,
         None,
         "three-leaf tree, depth-1 leaf, SIGHASH_NONE|ANYONECANPAY: commits "
         "to this input alone and to no output"),
        (t_three, three_leaf, 2, key[0], SIGHASH_ALL | SIGHASH_ANYONECANPAY,
         None,
         "three-leaf tree, depth-2 leaf, SIGHASH_ALL|ANYONECANPAY: commits "
         "to every output and to this input alone"),
    ]

    # The third is one tx with one input, spent through the 0xfa leaf whose
    # script is OP_RETURN. The first group already spends a 0xfa leaf, but
    # its script would succeed if it were run as tapscript.
    unknown_version_spends = [
        (t_unknown, unknown_leaf, 0, None, None, None,
         "unknown leaf version 0xfa at depth 1 whose script is OP_RETURN, "
         "so the spend is valid only if the script is not executed"),
    ]

    # The fourth is one tx with one input, spent with an annex through a
    # depth-0 tree whose only leaf is the 0xfa OP_RETURN leaf of the third.
    # The witness has three elements, and the annex comes off before the
    # control block is read. The leaf version keeps the spend valid without
    # a signature.
    depth0_unknown = {"id": 0, "script": "6a", "leafVersion": 0xfa}
    t_depth0_unknown = Tree(depth0_unknown)
    depth0_annex_spends = [
        (t_depth0_unknown, depth0_unknown, 0, None, None,
         bytes([ANNEX_TAG]) + b"p2mr depth-0 annex",
         "unknown leaf version 0xfa at depth 0 with an annex: three "
         "witness elements, the annex comes off before the control block "
         "is read, and the OP_RETURN leaf is not executed"),
    ]

    def out_script(n):
        return CScript(bytes.fromhex("0014")
                       + sha256(f"p2mr_spending/out/{n}".encode())[:20])

    out_spk = out_script(0)

    def spending_group(spends, first, n_outputs, sequences=None):
        # One tx spending prevouts first, first + 1, ...: the fee is 10000
        # and the outputs share the rest, the last one taking the remainder.
        utxos = [(100000 + 1000 * (first + i), s[0].script_pubkey)
                 for i, s in enumerate(spends)]
        left = sum(u[0] for u in utxos) - 10000
        share = left // n_outputs
        outputs = [(share, out_script(n)) for n in range(n_outputs - 1)]
        outputs.append((left - share * (n_outputs - 1),
                        out_script(n_outputs - 1)))
        tx = build_tx(len(spends), outputs, first, sequences)
        raw_unsigned = tx.serialize_without_witness().hex()
        spent = [CTxOut(amount, spk) for amount, spk in utxos]

        input_vectors = []
        for i, (tree, tree_json, leaf_id, k, hash_type, annex, comment) in enumerate(spends):
            script, version = tree.leaf_script(leaf_id)
            control = tree.control_block(leaf_id)
            intermediary = {
                "leafHash": tapleaf_hash(script, version).hex(),
                "merkleRoot": tree.merkle_root.hex(),
                "controlBlock": control.hex(),
                "sigMsg": None,
                "sigHash": None,
            }
            witness = []
            if k is not None:
                msg = TaprootSignatureMsg(tx, spent, hash_type, i, scriptpath=True,
                                          leaf_script=script, leaf_ver=version,
                                          annex=annex,
                                          codeseparator_pos=0xFFFFFFFF)
                sighash = TaggedHash("TapSighash", msg)
                sig = sign_schnorr(k, sighash)
                if hash_type != SIGHASH_DEFAULT:
                    sig += bytes([hash_type])
                intermediary["sigMsg"] = msg.hex()
                intermediary["sigHash"] = sighash.hex()
                witness.append(sig)
            witness += [script, control]
            if annex is not None:
                witness.append(annex)
            tx.wit.vtxinwit[i].scriptWitness.stack = witness
            input_vectors.append({
                "given": {
                    "txinIndex": i,
                    "scriptTree": tree_json,
                    "leafId": leaf_id,
                    "privkey": k.hex() if k else None,
                    "hashType": hash_type,
                    "annex": annex.hex() if annex else None,
                },
                "intermediary": intermediary,
                "expected": {"witness": [w.hex() for w in witness]},
                "comment": comment,
            })

        return {
            "given": {
                "rawUnsignedTx": raw_unsigned,
                "utxosSpent": [{"scriptPubKey": spk.hex(), "amountSats": amount}
                               for amount, spk in utxos],
            },
            "intermediary": {
                "hashAmounts": BIP341_sha_amounts(spent).hex(),
                "hashOutputs": BIP341_sha_outputs(tx).hex(),
                "hashPrevouts": BIP341_sha_prevouts(tx).hex(),
                "hashScriptPubkeys": BIP341_sha_scriptpubkeys(spent).hex(),
                "hashSequences": BIP341_sha_sequences(tx).hex(),
            },
            "inputSpending": input_vectors,
            "auxiliary": {"fullySignedTx": tx.serialize().hex()},
        }

    valid_groups = [
        spending_group(spends, 0, 1),
        spending_group(hash_type_spends, len(spends), 2,
                       [0xffffffff, 0xfffffffe, 0xfffffffd, 0xfffffffc,
                        0xfffffffb]),
        spending_group(unknown_version_spends,
                       len(spends) + len(hash_type_spends), 1),
        spending_group(depth0_annex_spends,
                       len(spends) + len(hash_type_spends)
                       + len(unknown_version_spends), 1),
    ]

    # ---- invalid spends: one tx each --------------------------------------
    invalid = []

    def invalid_case(vector_id, tree, witness, error, comment, first=0,
                     amount=100000):
        itx = build_tx(1, [(90000, out_spk)], first)
        itx.wit.vtxinwit[0].scriptWitness.stack = witness
        invalid.append({
            "id": vector_id,
            "given": {
                "rawTx": itx.serialize().hex(),
                "txinIndex": 0,
                "utxosSpent": [{"scriptPubKey": tree.script_pubkey.hex(),
                                "amountSats": amount}],
            },
            "expected": {"error": error},
            "comment": comment,
        })

    # A correctly signed spend of the two-leaf tree, then broken one way
    # per case. All invalid txs share the same deterministic shape, so one
    # signature fits them all.
    base_tx = build_tx(1, [(90000, out_spk)])
    base_spent = [CTxOut(100000, t_two.script_pubkey)]
    script, version = t_two.leaf_script(0)
    control = t_two.control_block(0)
    msg = TaprootSignatureMsg(base_tx, base_spent, SIGHASH_DEFAULT, 0,
                              scriptpath=True, leaf_script=script,
                              leaf_ver=version,
                              codeseparator_pos=0xFFFFFFFF)
    sig = sign_schnorr(key[0], TaggedHash("TapSighash", msg))

    invalid_case("p2mr_spend_invalid_signature", t_two,
                 [bytes([sig[0] ^ 0x01]) + sig[1:], script, control],
                 "invalid signature",
                 "first byte of an otherwise valid signature flipped")

    invalid_case("p2mr_spend_tampered_merkle_path", t_two,
                 [sig, script,
                  control[:1] + bytes([control[1] ^ 0x01]) + control[2:]],
                 "witness program mismatch",
                 "one bit of the Merkle path flipped: the computed root no "
                 "longer matches the witness program")

    invalid_case("p2mr_spend_control_byte_low_bit_zero", t_two,
                 [sig, script, bytes([control[0] & 0xfe]) + control[1:]],
                 "invalid control byte",
                 "the lowest bit of c[0] is 0; Script Validation fails if "
                 "c[0] & 1 = 0")

    invalid_case("p2mr_spend_single_witness_element", t_two,
                 [script],
                 "fewer than two witness elements",
                 "a P2MR witness needs at least a script and a control block")

    invalid_case("p2mr_spend_two_elements_ending_in_annex", t_two,
                 [script, bytes([ANNEX_TAG]) + b"x"],
                 "annex with fewer than two remaining witness elements",
                 "with exactly two elements the last may not start with 0x50")

    # One more level on top of the first group's depth-128 tree puts its
    # leaf 0 at depth 129. The Merkle path reaches the witness program and
    # the signature is valid, so the depth limit is the only rule the spend
    # breaks.
    deeper_tree = [deep_tree,
                   {"id": 129, "script": "51", "leafVersion": LEAF_VERSION_TAPSCRIPT}]
    t_deeper = Tree(deeper_tree)
    deep_script, deep_version = t_deeper.leaf_script(0)
    deep_control = t_deeper.control_block(0)
    assert len(deep_control) == 1 + 32 * 129
    deep_msg = TaprootSignatureMsg(base_tx,
                                   [CTxOut(100000, t_deeper.script_pubkey)],
                                   SIGHASH_DEFAULT, 0, scriptpath=True,
                                   leaf_script=deep_script,
                                   leaf_ver=deep_version,
                                   codeseparator_pos=0xFFFFFFFF)
    deep_sig = sign_schnorr(key[2], TaggedHash("TapSighash", deep_msg))
    invalid_case("p2mr_spend_control_block_too_deep", t_deeper,
                 [deep_sig, deep_script, deep_control],
                 "invalid control block size",
                 "the depth-128 tree of the first group with one more level "
                 "on top, spent through leaf 0 at depth 129; the Merkle path "
                 "reaches the witness program and the signature is valid, so "
                 "only the maximum depth of 128 rejects it")

    invalid_case("p2mr_spend_empty_witness", t_two,
                 [],
                 "empty witness",
                 "a witness program needs a witness")

    invalid_case("p2mr_spend_empty_control_block", t_two,
                 [sig, script, b""],
                 "invalid control block size",
                 "the control block must carry at least the control byte")

    invalid_case("p2mr_spend_control_block_bad_length", t_two,
                 [sig, script, control + b"\x00"],
                 "invalid control block size",
                 "control block length must be 1 + 32*m: 34 bytes is not")

    # 0x80 alone is ANYONECANPAY with no output type, which BIP 341 does not
    # define. The signature is over the message TaprootSignatureMsg builds
    # for 0x80. That function adds sha_outputs only for SIGHASH_ALL, as
    # SignatureHashSchnorr does, so the message has none. Without the hash
    # type check, Bitcoin Core accepts this spend. Applied to 0x80, the
    # SigMsg steps of BIP 341 would include sha_outputs, since 0x80 & 3 is
    # neither SIGHASH_NONE nor SIGHASH_SINGLE, and an implementation that
    # follows them rejects this spend by the signature as well.
    msg = TaprootSignatureMsg(base_tx, base_spent, SIGHASH_ANYONECANPAY, 0,
                              scriptpath=True, leaf_script=script,
                              leaf_ver=version,
                              codeseparator_pos=0xFFFFFFFF)
    sig_0x80 = (sign_schnorr(key[0], TaggedHash("TapSighash", msg))
                + bytes([SIGHASH_ANYONECANPAY]))
    invalid_case("p2mr_spend_undefined_hash_type", t_two,
                 [sig_0x80, script, control],
                 "invalid hash type",
                 "0x80 is not a defined hash type. The signature is over the "
                 "message TaprootSignatureMsg in Bitcoin Core's test framework "
                 "builds for 0x80, which has no sha_outputs, so an "
                 "implementation that builds the same message can reject this "
                 "spend only by the hash type check. Applied to 0x80, the "
                 "SigMsg steps of BIP 341 would include sha_outputs, and an "
                 "implementation that follows them also rejects this spend by "
                 "the signature")

    # The unsigned depth-0 witness the first group used under v0.12.0, on
    # the same prevout and amount as that group's input 3. The leaf now runs
    # and OP_CHECKSIG finds no signature.
    single_script, _ = t_single.leaf_script(0)
    invalid_case("p2mr_spend_depth_zero_missing_signature", t_single,
                 [single_script, t_single.control_block(0)],
                 "missing signature",
                 "The former depth-zero auto-success witness must now "
                 "execute the CHECKSIG leaf and fails without a signature.",
                 first=3, amount=100000 + 1000 * 3)

    # A 65-byte signature whose last byte is 0x00. The first 64 bytes are the
    # valid SIGHASH_DEFAULT signature, and BIP 341 accepts that hash type
    # only in the 64-byte form.
    invalid_case("p2mr_spend_explicit_default_hash_type", t_two,
                 [sig + bytes([SIGHASH_DEFAULT]), script, control],
                 "invalid hash type",
                 "a 65-byte signature whose last byte is 0x00; the first 64 "
                 "bytes are a valid SIGHASH_DEFAULT signature, so only the "
                 "rule that 0x00 takes the 64-byte form rejects it")

    # SIGHASH_SINGLE on input 1 of a two-input, one-output tx. Input 0 spends
    # leaf 0 of the two-leaf tree with a valid SIGHASH_DEFAULT signature, and
    # input 1 spends leaf 1. The signature of input 1 is over the message
    # TaprootSignatureMsg builds, which puts 32 zero bytes where
    # sha_single_output goes when the output is missing.
    def single_without_output(vector_id, hash_type, comment):
        stx = build_tx(2, [(191000, out_spk)])
        sspent = [CTxOut(100000, t_two.script_pubkey),
                  CTxOut(101000, t_two.script_pubkey)]
        stack = []
        for i, (k, ht) in enumerate([(key[0], SIGHASH_DEFAULT),
                                     (key[1], hash_type)]):
            leaf_script, leaf_version = t_two.leaf_script(i)
            smsg = TaprootSignatureMsg(stx, sspent, ht, i, scriptpath=True,
                                       leaf_script=leaf_script,
                                       leaf_ver=leaf_version,
                                       codeseparator_pos=0xFFFFFFFF)
            ssig = sign_schnorr(k, TaggedHash("TapSighash", smsg))
            if ht != SIGHASH_DEFAULT:
                ssig += bytes([ht])
            stack.append([ssig, leaf_script, t_two.control_block(i)])
        for i, witness in enumerate(stack):
            stx.wit.vtxinwit[i].scriptWitness.stack = witness
        invalid.append({
            "id": vector_id,
            "given": {
                "rawTx": stx.serialize().hex(),
                "txinIndex": 1,
                "utxosSpent": [{"scriptPubKey": u.scriptPubKey.hex(),
                                "amountSats": u.nValue} for u in sspent],
            },
            "expected": {"error": "invalid hash type"},
            "comment": comment,
        })

    single_without_output(
        "p2mr_spend_single_without_matching_output", SIGHASH_SINGLE,
        "two inputs and one output: input 1 signs with SIGHASH_SINGLE and "
        "there is no output 1, which BIP 341 fails. The signature is over "
        "the message TaprootSignatureMsg in Bitcoin Core's test framework "
        "builds, with 32 zero bytes where sha_single_output goes, so an "
        "implementation that does the same instead of failing accepts this "
        "spend")
    single_without_output(
        "p2mr_spend_single_anyonecanpay_without_matching_output",
        SIGHASH_SINGLE | SIGHASH_ANYONECANPAY,
        "the same with SIGHASH_SINGLE|ANYONECANPAY, whose message commits to "
        "input 1 alone: an implementation that checks for the missing output "
        "only without ANYONECANPAY accepts this spend")

    # ---- write ------------------------------------------------------------
    doc = {
        "version": 2,
        "comment": "BIP 360 P2MR spend-path test vectors. Deterministic: "
                   "privkeys are sha256('p2mr_spending/key/<n>'), prevout "
                   "txids sha256('p2mr_spending/prevout/<n>') in internal "
                   "byte order, BIP 340 signing with all-zero aux. In the "
                   "first group, the tree for txinIndex 4 is "
                   "p2mr_different_version_leaves from "
                   "p2mr_construction.json; txinIndex 3 is a signed "
                   "depth-zero CHECKSIG leaf. For inputs spent without a "
                   "signature, privkey/hashType/sigMsg/sigHash are null, and "
                   "annex is null unless the input carries one. The "
                   "scriptTree of txinIndex 5 in the first group "
                   "is 128 arrays deep, which puts this file at a JSON "
                   "nesting depth of 135, past the default depth limit of "
                   "some parsers (serde_json's is 128). In version 2 of "
                   "this file each invalid case gives txinIndex and "
                   "utxosSpent, as the valid groups do, where version 1 "
                   "gave a single utxoSpent.",
        "scriptPathSpending": valid_groups,
        "invalidSpending": invalid,
    }
    with open(out_path, "w") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")
    print(f"wrote {out_path}")


if __name__ == "__main__":
    main()
