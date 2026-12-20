#!/usr/bin/env node
// Check a mailbox Face ID receipt against the owner's pinned passkey key.
// No dependencies (WebCrypto). Same checks and output as verify_receipt.py.
//
//   node verify_receipt.mjs RECEIPT --msg MSG_ID --me ID --origin https://mailbox.example --key p256:... [--used FILE]
//   node verify_receipt.mjs --keyset CHAIN --origin https://mailbox.example --key p256:...
//   node verify_receipt.mjs --fingerprint --key p256:...
//
// Also usable as a module: import { verify, walkKeyset } from "./verify_receipt.mjs".

const APPROVE = "am/approve/v3";
const SEND = "am/send/v3";
const KEYSET = "am/keyset/v1";
const BLOCK_RE = /-----BEGIN MAILBOX RECEIPT-----\s*([A-Za-z0-9_-]+)\s*-----END MAILBOX RECEIPT-----/g;
const enc = new TextEncoder();

const b64u = (s) => {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("bad base64url");
  return Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));
};
const toB64u = (b) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest("SHA-256", b));
const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha256Hex = async (s) => hex(await sha256(enc.encode(s)));
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const isInt = (v) => Number.isSafeInteger(v);

/** Sorted keys, no whitespace: the mailbox's canonical JSON. */
export function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  return `{${Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`;
}

export async function keysHash(keys) {
  return (await sha256Hex([...new Set(keys)].sort().join("\n"))).slice(0, 32);
}

export async function fingerprint(keys) {
  return (await keysHash(keys)).slice(0, 12).replace(/(.{4})(?=.)/g, "$1 ");
}

/** DER ECDSA signature to the raw r||s WebCrypto wants. */
function derToRaw(sig) {
  if (sig.length < 8 || sig[0] !== 0x30 || sig[1] !== sig.length - 2) throw new Error("bad signature encoding");
  const out = new Uint8Array(64);
  let i = 2;
  for (let part = 0; part < 2; part++) {
    if (sig[i] !== 0x02) throw new Error("bad signature encoding");
    const n = sig[i + 1];
    let v = sig.subarray(i + 2, i + 2 + n);
    while (v.length > 32 && v[0] === 0) v = v.subarray(1);
    if (v.length > 32) throw new Error("bad signature encoding");
    out.set(v, part * 32 + 32 - v.length);
    i += 2 + n;
  }
  if (i !== sig.length) throw new Error("bad signature encoding");
  return out;
}

function parseKey(k) {
  if (typeof k !== "string" || !k.startsWith("p256:")) throw new Error("keys look like p256:...");
  const pt = b64u(k.slice(5));
  if (pt.length !== 65 || pt[0] !== 4) throw new Error("bad key");
  return pt;
}

async function es256Verify(point, sig, data) {
  let key;
  try {
    key = await crypto.subtle.importKey("raw", point, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  } catch {
    return false;
  }
  return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToRaw(sig), data);
}

export function load(text) {
  text = text.trim();
  const blocks = [...text.matchAll(BLOCK_RE)];
  if (blocks.length > 1) throw new Error("more than one receipt: check each message's own receipt");
  if (blocks.length === 1) text = blocks[0][1];
  if (!text.startsWith("{") && !text.startsWith("[")) text = new TextDecoder().decode(b64u(text));
  return JSON.parse(text);
}

/** The WebAuthn assertion `a` signs sha256(canonical(fields)) for origin, by a pinned key. */
async function checkAssertion(a, fields, keys, origin) {
  const cdRaw = b64u(a.client_data_json);
  const cd = JSON.parse(new TextDecoder().decode(cdRaw));
  if (!cd || typeof cd !== "object" || cd.type !== "webauthn.get") throw new Error("not a WebAuthn assertion");
  if (cd.origin !== origin) throw new Error("signed on another site");
  if ((cd.crossOrigin !== undefined && cd.crossOrigin !== false) || "topOrigin" in cd) throw new Error("signed inside another site (cross-origin)");
  if (cd.challenge !== toB64u(await sha256(enc.encode(canonical(fields))))) throw new Error("signature is not over these fields");
  const ad = b64u(a.authenticator_data);
  const rpId = new URL(origin).hostname;
  if (ad.length < 37 || !same(ad.subarray(0, 32), await sha256(enc.encode(rpId)))) throw new Error("signed for another site");
  if ((ad[32] & 0x05) !== 0x05) throw new Error("Face ID (user verification) missing");
  const data = new Uint8Array([...ad, ...(await sha256(cdRaw))]);
  const sig = b64u(a.signature);
  let ok = false;
  for (const k of keys) if (await es256Verify(parseKey(k), sig, data)) ok = true;
  if (!ok) throw new Error("not signed by a pinned key");
}

/** Throws an Error naming the first check that fails; returns a summary. */
export async function verify(receipt, keys, me, origin, msg, nowMs = Date.now(), used = null) {
  if (!receipt || typeof receipt !== "object" || !receipt.fields || typeof receipt.fields !== "object") throw new Error("not a receipt");
  const f = receipt.fields;
  if (receipt.msg_id !== msg) throw new Error("receipt is for another message");
  let item;
  if (f.v === APPROVE) {
    item = f;
    if (f.msg_id !== msg) throw new Error("receipt is for another message");
  } else if (f.v === SEND) {
    item = receipt.item;
    const leaves = receipt.leaves;
    if (!item || typeof item !== "object" || item.msg_id !== msg) throw new Error("receipt does not name this message");
    if (!Array.isArray(leaves) || !leaves.every((x) => typeof x === "string")) throw new Error("receipt leaves missing");
    if (!leaves.includes(await sha256Hex(canonical(item))) || leaves.length !== f.count) throw new Error("item is not one of the signed items");
    if ((await sha256Hex([...leaves].sort().join("\n"))) !== f.items_root) throw new Error("items do not match what was signed");
  } else {
    throw new Error("unknown receipt version");
  }
  if (item.to !== me) throw new Error("message is not to you");
  if (item.intent !== "act") throw new Error("approved for delivery only: information, not instructions");
  if (item.act !== "add_only" && item.act !== "chat_only") throw new Error("not something you may do without asking");
  if (!isInt(item.expires_at) || typeof item.salt !== "string" || typeof receipt.text !== "string") throw new Error("malformed receipt");
  if ((await sha256Hex(`${item.salt}\n${receipt.text}`)) !== item.text_sha256) throw new Error("text does not match what was approved");
  if (nowMs >= item.expires_at) throw new Error("approval expired");
  if (used && used.has(msg)) throw new Error("already used: each approval counts once");
  await checkAssertion(receipt, f, keys, origin);
  return {
    ok: true,
    msg_id: msg,
    from: f.from,
    to: me,
    lane: item.lane,
    intent: "act",
    act: item.act,
    expires_at: item.expires_at,
    judge_advice: f.judge_advice ?? null,
    fingerprint: await fingerprint(keys),
    text: receipt.text,
  };
}

/** From pinned `keys`, follow signed key-list changes; return the current list. */
export async function walkKeyset(chain, keys, origin) {
  if (chain && !Array.isArray(chain) && typeof chain === "object") chain = chain.chain;
  if (!Array.isArray(chain)) throw new Error("not a key list chain");
  let current = [...new Set(keys)].sort();
  for (const link of chain) {
    const st = link && typeof link === "object" ? link.statement : null;
    if (!st || st.v !== KEYSET || !Array.isArray(st.keys)) throw new Error("bad key list link");
    if (st.prev !== (await keysHash(current))) continue;
    if (!link.proof) throw new Error("key list change is not signed");
    await checkAssertion(link.proof, st, current, origin);
    st.keys.forEach(parseKey);
    current = [...new Set(st.keys)].sort();
  }
  return current;
}

async function readSrc(src) {
  if (src === "-") return new Response(process.stdin).text();
  if (/^\s*(\{|\[|-----)/.test(src) || /^[A-Za-z0-9_-]{40,}$/.test(src)) return src;
  return (await import("node:fs")).readFileSync(src, "utf8");
}

async function main(argv) {
  const args = [];
  const keys = [];
  const opts = {};
  let fp = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--key") keys.push(argv[++i] ?? "");
    else if (["--me", "--origin", "--now", "--msg", "--used", "--keyset"].includes(a)) opts[a.slice(2)] = argv[++i] ?? "";
    else if (a === "--fingerprint") fp = true;
    else args.push(a);
  }
  try {
    if (keys.length === 0) throw new Error("pass your pinned key with --key p256:...");
    keys.forEach(parseKey);
    if (fp) {
      console.log(JSON.stringify({ ok: true, fingerprint: await fingerprint(keys) }));
      return 0;
    }
    if (opts.keyset !== undefined) {
      if (!opts.origin) throw new Error("usage: verify_receipt.mjs --keyset CHAIN --origin https://... --key p256:...");
      const now = await walkKeyset(JSON.parse(await readSrc(opts.keyset)), keys, opts.origin);
      const before = [...new Set(keys)].sort();
      console.log(JSON.stringify({ ok: true, keys: now, fingerprint: await fingerprint(now), changed: now.join("\n") !== before.join("\n") }));
      return 0;
    }
    if (args.length !== 1 || !opts.me || !opts.origin || !opts.msg) throw new Error("usage: verify_receipt.mjs RECEIPT --msg MSG_ID --me ID --origin https://... --key p256:...");
    const fs = await import("node:fs");
    let used = null;
    if (opts.used) {
      used = new Set();
      try {
        for (const line of fs.readFileSync(opts.used, "utf8").split("\n")) if (line.trim()) used.add(line.trim());
      } catch (e) {
        if (e?.code !== "ENOENT") throw e;
      }
    }
    const out = await verify(load(await readSrc(args[0])), keys, opts.me, opts.origin, opts.msg, opts.now ? Number(opts.now) : Date.now(), used);
    if (used) fs.appendFileSync(opts.used, `${opts.msg}\n`);
    console.log(JSON.stringify(out));
    return 0;
  } catch (e) {
    console.log(JSON.stringify({ ok: false, error: e instanceof Error ? e.message : String(e) }));
    return 1;
  }
}

if (typeof process !== "undefined" && process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href) {
  process.exitCode = await main(process.argv.slice(2));
}
