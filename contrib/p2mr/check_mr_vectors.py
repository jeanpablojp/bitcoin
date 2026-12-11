#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Recompute the valid mr() test vectors without Bitcoin Core.

usage: python3 -I contrib/p2mr/check_mr_vectors.py FILE

FILE is the output of gen_mr_vectors.py, or the BIP text itself. Every
scriptPubKey in it is recomputed here from BIP 341 tagged hashes, the leaf
scripts written out by hand, and BIP 32 derivation on a small pure-Python
secp256k1, then compared in order. Nothing here shares code with Bitcoin
Core. The descriptors are rebuilt by hand in the generator's order, so a new
vector there needs its line here too.

The secp256k1 code is variable-time and only meant for public test keys.
"""
import hashlib
import hmac
import re
import sys

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and (p1[1] + p2[1]) % P == 0:
        return None
    if p1 == p2:
        lam = 3 * p1[0] * p1[0] * pow(2 * p1[1], P - 2, P) % P
    else:
        lam = (p2[1] - p1[1]) * pow(p2[0] - p1[0], P - 2, P) % P
    x = (lam * lam - p1[0] - p2[0]) % P
    return (x, (lam * (p1[0] - x) - p1[1]) % P)


def mul(k, point=G):
    out = None
    while k:
        if k & 1:
            out = add(out, point)
        point = add(point, point)
        k >>= 1
    return out


def ser_p(point):
    return bytes([2 + (point[1] & 1)]) + point[0].to_bytes(32, "big")


def b58decode_check(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    raw = b"\x00" * (len(s) - len(s.lstrip("1"))) + raw
    payload, check = raw[:-4], raw[-4:]
    assert hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] == check
    return payload


def wif_xonly(wif):
    payload = b58decode_check(wif)
    assert payload[0] == 0x80 and len(payload) == 34 and payload[33] == 1
    return mul(int.from_bytes(payload[1:33], "big"))[0].to_bytes(32, "big").hex()


def xprv_child_xonly(xprv, path):
    payload = b58decode_check(xprv)
    chain, k = payload[13:45], int.from_bytes(payload[46:78], "big")
    for i in path:
        assert i < 2**31
        mac = hmac.new(chain, ser_p(mul(k)) + i.to_bytes(4, "big"), hashlib.sha512).digest()
        k, chain = (int.from_bytes(mac[:32], "big") + k) % N, mac[32:]
    return mul(k)[0].to_bytes(32, "big").hex()


def tagged(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def leaf(script_hex):
    script = bytes.fromhex(script_hex)
    assert len(script) < 0xfd
    return tagged("TapLeaf", bytes([0xc0, len(script)]) + script)


def branch(a, b):
    return tagged("TapBranch", min(a, b) + max(a, b))


def pk(x):
    return "20" + x + "ac"


def and_v_pk_older144(x):
    # <x> OP_CHECKSIGVERIFY <144> OP_CHECKSEQUENCEVERIFY; 144 is 0x9000 as a script number.
    return "20" + x + "ad" + "029000" + "b2"


def multi_a_2(x, y):
    # <x> OP_CHECKSIG <y> OP_CHECKSIGADD OP_2 OP_NUMEQUAL
    return "20" + x + "ac" + "20" + y + "ba" + "52" + "9c"


def spk(root):
    return "5220" + root.hex()


def main():
    text = open(sys.argv[1], encoding="utf-8").read()
    got = re.findall(r"^\*{2,3} <tt>(52[0-9a-f]{66})</tt>$", text, re.M)

    a = "a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd"
    b = "669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0"
    assert wif_xonly("L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1") == a
    assert wif_xonly("KzoAz5CanayRKex3fSLQ2BwJpN7U52gZvxMyk78nDMHuqrUxuSJy") == b
    xprv = "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc"
    t1, t2, t3 = ("72ea6adcf1d371dea8fba1035a09f3d24ed5a059799bae114084130ee5898e69",
                  "2352d137f2f3ab38d1eaa976758873377fa5ebb817372c71e2c542313d4abda8",
                  "7337c0dd4253cb86f2c43a2351aadd82cccb12a172cd120452b9bb8324f2186a")
    s1 = "b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007"

    two = spk(branch(leaf(pk(a)), leaf(pk(b))))
    want = [
        two,  # x-only keys
        two,  # WIF keys
        two,  # leaves swapped
        two,  # compressed key with 03 prefix
        two,  # compressed key with 02 prefix
        spk(branch(leaf(pk(t1)), branch(leaf(pk(t2)), leaf(pk(t3))))),
        spk(leaf(pk(s1))),  # a single leaf: its leaf hash is the root
        spk(branch(leaf(pk(a)), branch(leaf(and_v_pk_older144(b)), leaf(multi_a_2(a, b))))),
    ]
    # Ranged: leaves at m/0/i and m/1/i under the xprv.
    for i in range(3):
        want.append(spk(branch(leaf(pk(xprv_child_xonly(xprv, [0, i]))), leaf(pk(xprv_child_xonly(xprv, [1, i]))))))
    # Multipath <0;1> against a fixed /2 branch.
    for first in (0, 1):
        for i in range(3):
            want.append(spk(branch(leaf(pk(xprv_child_xonly(xprv, [first, i]))), leaf(pk(xprv_child_xonly(xprv, [2, i]))))))
    # Multipath <0;1> and <3;4> in lockstep, one tuple per leaf. The generator
    # writes this one with the xpub of the same key.
    for first, second in ((0, 3), (1, 4)):
        for i in range(3):
            want.append(spk(branch(leaf(pk(xprv_child_xonly(xprv, [first, i]))), leaf(pk(xprv_child_xonly(xprv, [second, i]))))))

    print("scripts in file: %d, recomputed: %d" % (len(got), len(want)))
    bad = 0
    for k, (g, w) in enumerate(zip(got, want)):
        ok = g == w
        bad += not ok
        print("%s %2d %s" % ("ok  " if ok else "FAIL", k, g if ok else "got %s want %s" % (g, w)))
    sys.exit(1 if bad or len(got) != len(want) else 0)


if __name__ == "__main__":
    main()
