#!/usr/bin/env python3
"""Check a mailbox Face ID receipt against the owner's pinned passkey key.

Standard library only (uses the `cryptography` package when it is there).

    python3 verify_receipt.py RECEIPT --msg MSG_ID --me ID --origin https://mailbox.example --key p256:... [--used FILE]
    python3 verify_receipt.py --keyset CHAIN --origin https://mailbox.example --key p256:...
    python3 verify_receipt.py --fingerprint --key p256:...

RECEIPT: the receipt JSON, a file holding it, or "-" for stdin. Repeat
--key for each pinned key. Prints one JSON line; exit status 0 only when it
holds.

A receipt holds only when: it is for --msg and to --me; the owner chose
"let you do it" (intent "act") and the mailbox allowed it (act add_only or
chat_only); the salted sha256 of the text matches; it has not expired; the
WebAuthn assertion is type "webauthn.get", from exactly --origin, not
cross-origin, over a challenge equal to sha256 of the canonical JSON of the
signed fields, for the origin's rpIdHash, with user present and verified;
and an ES256 signature by a pinned key checks. With --used FILE it also
refuses a message id already in FILE, and adds it on success.

--keyset walks the owner's signed key-list changes from the keys you pinned
and prints the current list: each change must be signed by a key in the
list before it. --fingerprint prints the short fingerprint of --key keys,
to compare with the one the owner sees in the mailbox.
"""
import base64, hashlib, json, os, re, sys, time
from urllib.parse import urlsplit

APPROVE = "am/approve/v3"
SEND = "am/send/v3"
KEYSET = "am/keyset/v1"
BLOCK_RE = re.compile(r"-----BEGIN MAILBOX RECEIPT-----\s*([A-Za-z0-9_-]+)\s*-----END MAILBOX RECEIPT-----")


def b64u(s):
    if not isinstance(s, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", s):
        raise ValueError("bad base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64u_enc(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def sha256_hex(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def canonical(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def keys_hash(keys):
    return sha256_hex("\n".join(sorted(set(keys))))[:32]


def fingerprint(keys):
    h = keys_hash(keys)[:12]
    return " ".join(h[i:i + 4] for i in range(0, 12, 4))


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


# ---- P-256 ECDSA, pure Python fallback ----
P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        m = (3 * x1 * x1 - 3) * pow(2 * y1, -1, P) % P
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (m * m - x1 - x2) % P
    return (x3, (m * (x1 - x3) - y1) % P)


def _mul(k, pt):
    out = None
    while k:
        if k & 1:
            out = _add(out, pt)
        pt = _add(pt, pt)
        k >>= 1
    return out


def _der(sig):
    if len(sig) < 8 or sig[0] != 0x30 or sig[1] != len(sig) - 2:
        raise ValueError("bad signature encoding")
    out, i = [], 2
    for _ in range(2):
        if sig[i] != 0x02:
            raise ValueError("bad signature encoding")
        n = sig[i + 1]
        out.append(int.from_bytes(sig[i + 2:i + 2 + n], "big"))
        i += 2 + n
    if i != len(sig):
        raise ValueError("bad signature encoding")
    return out


def es256_verify(point, sig, data):
    try:
        if os.environ.get("VERIFY_RECEIPT_PURE"):
            raise ImportError
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import hashes
        from cryptography.exceptions import InvalidSignature
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
        try:
            key.verify(sig, data, ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False
    except ImportError:
        pass
    x, y = int.from_bytes(point[1:33], "big"), int.from_bytes(point[33:], "big")
    if not (x < P and y < P and (y * y - x * x * x + 3 * x - B) % P == 0):
        return False
    r, s = _der(sig)
    if not (0 < r < N and 0 < s < N):
        return False
    e = int.from_bytes(hashlib.sha256(data).digest(), "big")
    w = pow(s, -1, N)
    pt = _add(_mul(e * w % N, G), _mul(r * w % N, (x, y)))
    return pt is not None and pt[0] % N == r


def parse_key(k):
    if not k.startswith("p256:"):
        raise ValueError("keys look like p256:...")
    pt = b64u(k[5:])
    if len(pt) != 65 or pt[0] != 4:
        raise ValueError("bad key")
    return pt


def load(text):
    text = text.strip()
    blocks = BLOCK_RE.findall(text)
    if len(blocks) > 1:
        raise ValueError("more than one receipt: check each message's own receipt")
    if blocks:
        text = blocks[0]
    if not text.startswith(("{", "[")):
        text = b64u(text).decode("utf-8")
    return json.loads(text)


def check_assertion(a, fields, keys, origin):
    """The WebAuthn assertion `a` signs sha256(canonical(fields)) for origin, by a pinned key."""
    cd_raw = b64u(a["client_data_json"])
    cd = json.loads(cd_raw)
    if not isinstance(cd, dict) or cd.get("type") != "webauthn.get":
        raise ValueError("not a WebAuthn assertion")
    if cd.get("origin") != origin:
        raise ValueError("signed on another site")
    if cd.get("crossOrigin", False) is not False or "topOrigin" in cd:
        raise ValueError("signed inside another site (cross-origin)")
    if cd.get("challenge") != b64u_enc(hashlib.sha256(canonical(fields).encode("utf-8")).digest()):
        raise ValueError("signature is not over these fields")
    ad = b64u(a["authenticator_data"])
    rp_id = urlsplit(origin).hostname or ""
    if len(ad) < 37 or ad[:32] != hashlib.sha256(rp_id.encode()).digest():
        raise ValueError("signed for another site")
    if ad[32] & 0x05 != 0x05:
        raise ValueError("Face ID (user verification) missing")
    data = ad + hashlib.sha256(cd_raw).digest()
    sig = b64u(a["signature"])
    if not any(es256_verify(parse_key(k), sig, data) for k in keys):
        raise ValueError("not signed by a pinned key")


def verify(receipt, keys, me, origin, msg, now_ms=None, used=None):
    """Raise ValueError naming the first check that fails; return a summary."""
    if not isinstance(receipt, dict) or not isinstance(receipt.get("fields"), dict):
        raise ValueError("not a receipt")
    f = receipt["fields"]
    if receipt.get("msg_id") != msg:
        raise ValueError("receipt is for another message")
    if f.get("v") == APPROVE:
        item = f
        if f.get("msg_id") != msg:
            raise ValueError("receipt is for another message")
    elif f.get("v") == SEND:
        item = receipt.get("item")
        leaves = receipt.get("leaves")
        if not isinstance(item, dict) or item.get("msg_id") != msg:
            raise ValueError("receipt does not name this message")
        if not isinstance(leaves, list) or not all(isinstance(x, str) for x in leaves):
            raise ValueError("receipt leaves missing")
        if sha256_hex(canonical(item)) not in leaves or len(leaves) != f.get("count"):
            raise ValueError("item is not one of the signed items")
        if sha256_hex("\n".join(sorted(leaves))) != f.get("items_root"):
            raise ValueError("items do not match what was signed")
    else:
        raise ValueError("unknown receipt version")
    if item.get("to") != me:
        raise ValueError("message is not to you")
    if item.get("intent") != "act":
        raise ValueError("approved for delivery only: information, not instructions")
    if item.get("act") not in ("add_only", "chat_only"):
        raise ValueError("not something you may do without asking")
    if not is_int(item.get("expires_at")) or not isinstance(item.get("salt"), str) or not isinstance(receipt.get("text"), str):
        raise ValueError("malformed receipt")
    if sha256_hex(item["salt"] + "\n" + receipt["text"]) != item.get("text_sha256"):
        raise ValueError("text does not match what was approved")
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    if now_ms >= item["expires_at"]:
        raise ValueError("approval expired")
    if used is not None and msg in used:
        raise ValueError("already used: each approval counts once")
    check_assertion(receipt, f, keys, origin)
    return {"ok": True, "msg_id": msg, "from": f.get("from"), "to": me, "lane": item.get("lane"),
            "intent": "act", "act": item["act"], "expires_at": item["expires_at"],
            "judge_advice": f.get("judge_advice"), "fingerprint": fingerprint(keys), "text": receipt["text"]}


def walk_keyset(chain, keys, origin):
    """From pinned `keys`, follow signed key-list changes; return the current list."""
    if isinstance(chain, dict):
        chain = chain.get("chain")
    if not isinstance(chain, list):
        raise ValueError("not a key list chain")
    current = sorted(set(keys))
    for link in chain:
        st = link.get("statement") if isinstance(link, dict) else None
        if not isinstance(st, dict) or st.get("v") != KEYSET or not isinstance(st.get("keys"), list):
            raise ValueError("bad key list link")
        if st.get("prev") != keys_hash(current):
            continue
        if not link.get("proof"):
            raise ValueError("key list change is not signed")
        check_assertion(link["proof"], st, current, origin)
        for k in st["keys"]:
            parse_key(k)
        current = sorted(set(st["keys"]))
    return current


def read_src(src):
    if src == "-":
        return sys.stdin.read()
    if src.lstrip().startswith(("{", "[", "-----")) or re.fullmatch(r"[A-Za-z0-9_-]{40,}", src):
        return src
    with open(src, encoding="utf-8") as fh:
        return fh.read()


def main(argv):
    args, keys, opts, flags = [], [], {}, set()
    it = iter(argv)
    for a in it:
        if a == "--key":
            keys.append(next(it, ""))
        elif a in ("--me", "--origin", "--now", "--msg", "--used", "--keyset"):
            opts[a[2:]] = next(it, "")
        elif a == "--fingerprint":
            flags.add("fingerprint")
        else:
            args.append(a)
    try:
        if not keys:
            raise ValueError("pass your pinned key with --key p256:...")
        for k in keys:
            parse_key(k)
        if "fingerprint" in flags:
            print(json.dumps({"ok": True, "fingerprint": fingerprint(keys)}))
            return 0
        if "keyset" in opts:
            if "origin" not in opts:
                raise ValueError("usage: verify_receipt.py --keyset CHAIN --origin https://... --key p256:...")
            now_keys = walk_keyset(json.loads(read_src(opts["keyset"])), keys, opts["origin"])
            print(json.dumps({"ok": True, "keys": now_keys, "fingerprint": fingerprint(now_keys),
                              "changed": now_keys != sorted(set(keys))}))
            return 0
        if len(args) != 1 or not all(k in opts for k in ("me", "origin", "msg")):
            raise ValueError("usage: verify_receipt.py RECEIPT --msg MSG_ID --me ID --origin https://... --key p256:...")
        used = None
        if opts.get("used"):
            try:
                with open(opts["used"], encoding="utf-8") as fh:
                    used = set(line.strip() for line in fh if line.strip())
            except FileNotFoundError:
                used = set()
        now = int(opts["now"]) if opts.get("now") else None
        out = verify(load(read_src(args[0])), keys, opts["me"], opts["origin"], opts["msg"], now, used)
        if used is not None:
            with open(opts["used"], "a", encoding="utf-8") as fh:
                fh.write(opts["msg"] + "\n")
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        print(json.dumps({"ok": False, "error": str(e) or type(e).__name__}))
        return 1
    print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
