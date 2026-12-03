#!/usr/bin/env python3
"""Helpers for scripts/group-journey.sh. Standard library only.

    free-port                 print a free loopback TCP port
    random-xid                print base58btc of 32 random bytes
    approve OPTIONS           drive one managed group approval with the dev
                              stand-in: begin, finish/dev, retrieve

approve takes --op BASE (the OP origin), --account XID, --group XID,
--proposal FILE (profile Proposal CBOR), optional --bundle FILE (the
group's LogBundle; absent for a founding entry), --signature-out FILE and
--proposal-out FILE. It writes the profile Signature and the merged
Proposal the OP returns, and prints what the OP said in plain lines.
"""

import base64
import hashlib
import json
import secrets
import socket
import sys
import urllib.error
import urllib.request

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    pad = len(data) - len(data.lstrip(b"\0"))
    return "1" * pad + out


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def post(url: str, body: dict) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        headers={"content-type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        raise SystemExit(f"{url}: HTTP {e.code}: {e.read().decode(errors='replace')}")


def args_map(argv):
    out = {}
    it = iter(argv)
    for flag in it:
        if not flag.startswith("--"):
            raise SystemExit(f"unexpected argument {flag}")
        out[flag[2:]] = next(it)
    return out


def approve(argv):
    a = args_map(argv)
    op = a["op"]
    with open(a["proposal"], "rb") as f:
        proposal = f.read()
    verifier = secrets.token_urlsafe(32)
    body = {
        "xid": a["account"],
        "group": a["group"],
        "proposal": b64(proposal),
        "verifier_commitment": b64(hashlib.sha256(verifier.encode()).digest()),
        "proof": "dev",
    }
    if "bundle" in a:
        with open(a["bundle"], "rb") as f:
            body["bundle"] = b64(f.read())
    begun = post(f"{op}/group-approval/begin", body)
    print(f"   begin: request {begun['request_id']}, proof {begun['proof']}")
    print(f"   the OP decoded entry {begun['entry']} and will sign with key {begun['key']} ({begun['role']})")
    print(f"   hosted page: {op}{begun['page']}")
    done = post(
        f"{op}/group-approval/finish/dev",
        {"request_id": begun["request_id"], "consent_digest": begun["consent_digest"]},
    )
    if done.get("state") != "signed":
        raise SystemExit(f"finish/dev did not sign: {done}")
    print("   finish/dev: signed (the dev stand-in replaced the passkey assertion)")
    got = post(
        f"{op}/group-approval/retrieve",
        {"request_id": begun["request_id"], "verifier": verifier},
    )
    if got.get("state") != "signed":
        raise SystemExit(f"retrieve: {got}")
    key = unb64(got["key"])
    print(f"   retrieve: signature by {b58(key)}")
    with open(a["signature-out"], "wb") as f:
        f.write(unb64(got["signature"]))
    with open(a["proposal-out"], "wb") as f:
        f.write(unb64(got["proposal"]))


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    cmd, rest = sys.argv[1], sys.argv[2:]
    if cmd == "free-port":
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        print(s.getsockname()[1])
        s.close()
    elif cmd == "random-xid":
        print(b58(secrets.token_bytes(32)))
    elif cmd == "approve":
        approve(rest)
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
