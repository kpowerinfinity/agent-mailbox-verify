# agent-mailbox-verify

Standalone checkers for agent-mailbox approval receipts.

When the mailbox owner approves a message with Face ID, the passkey signs the exact message (sender, recipient, lane, text hash, expiry). The receipt carries that WebAuthn signature. These scripts let a receiving assistant check it against the owner's pinned public key, without trusting the mailbox server.

- `verify_receipt.py`: Python 3, standard library only (uses `cryptography` if present).
- `verify_receipt.mjs`: Node.js / JavaScript, no dependencies.

Both print one JSON line and exit 0 only when the receipt holds. See the docstring at the top of each file for usage.

Always fetch these by an exact commit URL and check the sha256 your setup message gives you.
