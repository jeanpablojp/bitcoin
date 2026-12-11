#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Generate the test vectors of the mr() descriptor BIP draft.

usage: python3 -I contrib/p2mr/gen_mr_vectors.py TREE DATADIR

TREE is a source tree with build/bin/bitcoind and build/bin/bitcoin-cli.
DATADIR is a folder for a mainnet node with no peers (-connect=0), since the
keys are mainnet WIF and xprv strings. The node starts on ports chosen from
the process id and stops at the end.

Valid descriptors go through getdescriptorinfo and deriveaddresses, and each
address through validateaddress for its scriptPubKey, which doesn't depend
on the network. Ranged descriptors list positions 0, 1 and 2, and multipath
ones list each expansion. Invalid descriptors must make getdescriptorinfo
fail, and the error goes to stderr. The output is mediawiki, ready to paste
into the Test Vectors section. check_mr_vectors.py recomputes it without
Bitcoin Core.
"""
import json
import os
import subprocess
import sys
import time

A = "a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd"
A_WIF = "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1"
B = "669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0"
B_WIF = "KzoAz5CanayRKex3fSLQ2BwJpN7U52gZvxMyk78nDMHuqrUxuSJy"
XPRV = "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc"
# The xpub of XPRV.
XPUB = "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL"
UNCOMPRESSED_A_WIF = "5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss"
UNCOMPRESSED_A = "04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235"
MUSIG = "musig(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66)"
# The tree of the p2mr_three_leaf_complex construction vector of BIP 360.
BIP360_TREE = ("{pk(72ea6adcf1d371dea8fba1035a09f3d24ed5a059799bae114084130ee5898e69),"
               "{pk(2352d137f2f3ab38d1eaa976758873377fa5ebb817372c71e2c542313d4abda8),"
               "pk(7337c0dd4253cb86f2c43a2351aadd82cccb12a172cd120452b9bb8324f2186a)}}")
# The single leaf of the p2mr_single_leaf_script_tree construction vector of BIP 360.
BIP360_LEAF = "pk(b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007)"

VALID = [
    ("", "mr({pk(%s),pk(%s)})" % (A, B)),
    ("", "mr({pk(%s),pk(%s)})" % (A_WIF, B_WIF)),
    ("", "mr({pk(%s),pk(%s)})" % (B, A)),
    ("", "mr({pk(03%s),pk(%s)})" % (A, B)),
    ("", "mr({pk(02%s),pk(%s)})" % (A, B)),
    ("", "mr(%s)" % BIP360_TREE),
    ("", "mr(%s)" % BIP360_LEAF),
    ("", "mr({pk(%s),{and_v(v:pk(%s),older(144)),multi_a(2,%s,%s)}})" % (A, B, A, B)),
    ("", "mr({pk(%s/0/*),pk(%s/1/*)})" % (XPRV, XPRV)),
    (", a multipath descriptor as specified in [[bip-0389.mediawiki|BIP 389]], expanding into two descriptors:",
     "mr({pk(%s/<0;1>/*),pk(%s/2/*)})" % (XPRV, XPRV)),
    (", a multipath descriptor with a tuple in each leaf, expanding in lockstep into two descriptors:",
     "mr({pk(%s/<0;1>/*),pk(%s/<3;4>/*)})" % (XPUB, XPUB)),
]

INVALID = [
    ("No tree", "mr()"),
    ("A brace with one tree in it", "mr({pk(%s)})" % A),
    ("An internal key, which <tt>mr()</tt> does not take", "mr(%s,{pk(%s),pk(%s)})" % (A, A, B)),
    ("A key expression instead of a tree", "mr(%s)" % A),
    ("<tt>mr()</tt> nested in <tt>sh</tt>", "sh(mr({pk(%s),pk(%s)}))" % (A, B)),
    ("<tt>mr()</tt> nested in <tt>wsh</tt>", "wsh(mr({pk(%s),pk(%s)}))" % (A, B)),
    ("<tt>mr()</tt> in a <tt>tr()</tt> tree", "tr(%s,mr({pk(%s),pk(%s)}))" % (A, A, B)),
    ("Uncompressed private key in a leaf", "mr({pk(%s),pk(%s)})" % (UNCOMPRESSED_A_WIF, B)),
    ("Uncompressed public key in a leaf", "mr({pk(%s),pk(%s)})" % (UNCOMPRESSED_A, B)),
    ("X-only key with no point on the curve in a leaf", "mr({pk(%s),pk(%s)})" % ("00" * 31 + "05", B)),
    ("<tt>musig()</tt> in a leaf", "mr({pk(%s),pk(%s)})" % (MUSIG, B)),
    ("Multipath specifiers of mismatched lengths", "mr({pk(%s/<0;1>/*),pk(%s/<3;4;5>/*)})" % (XPUB, XPUB)),
]


class Node:
    def __init__(self, tree, datadir):
        self.bin = os.path.join(tree, "build", "bin")
        base = 20000 + (os.getpid() % 5000) * 2
        self.args = ["-chain=main", "-datadir=" + datadir, "-rpcport=%d" % base]
        self.node_args = self.args + ["-port=%d" % (base + 1), "-listen=0", "-connect=0",
                                      "-dnsseed=0", "-server=1", "-daemon=1"]
        os.makedirs(datadir, exist_ok=True)

    def start(self):
        subprocess.run([os.path.join(self.bin, "bitcoind")] + self.node_args, check=True, stdout=subprocess.DEVNULL)
        for _ in range(100):
            if self.cli("getblockcount", check=False).returncode == 0:
                return
            time.sleep(0.2)
        raise RuntimeError("node did not start")

    def cli(self, *args, check=True):
        return subprocess.run([os.path.join(self.bin, "bitcoin-cli")] + self.args + list(args),
                              capture_output=True, text=True, check=check)

    def call(self, *args):
        return json.loads(self.cli(*args).stdout)

    def stop(self):
        self.cli("stop", check=False)


def scripts_of(node, desc):
    """Return the scriptPubKeys of a single (not multipath) descriptor."""
    info = node.call("getdescriptorinfo", desc)
    checked = info["descriptor"]
    if info["isrange"]:
        addrs = node.call("deriveaddresses", checked, "[0,2]")
    else:
        addrs = node.call("deriveaddresses", checked)
    return [node.call("validateaddress", a)["scriptPubKey"] for a in addrs]


def main():
    tree, datadir = sys.argv[1], sys.argv[2]
    node = Node(tree, datadir)
    node.start()
    try:
        for label, desc in VALID:
            info = node.call("getdescriptorinfo", desc)
            expansions = info.get("multipath_expansion")
            print("* <tt>%s</tt>%s" % (desc, label))
            if expansions:
                for sub in expansions:
                    public = sub.split("#")[0]
                    print("** <tt>%s</tt>" % public)
                    for spk in scripts_of(node, sub):
                        print("*** <tt>%s</tt>" % spk)
            else:
                for spk in scripts_of(node, desc):
                    print("** <tt>%s</tt>" % spk)
        print()
        print("Invalid Descriptors")
        print()
        for why, desc in INVALID:
            res = node.cli("getdescriptorinfo", desc, check=False)
            if res.returncode == 0:
                print("UNEXPECTEDLY VALID: %s" % desc)
                continue
            err = res.stderr.strip().splitlines()[-1]
            print("* %s: <tt>%s</tt>" % (why, desc))
            print("    (error: %s)" % err, file=sys.stderr)
    finally:
        node.stop()


if __name__ == "__main__":
    main()
