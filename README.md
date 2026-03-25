# TEE Signer — Hardware-Rooted Stellar Transaction Signer

A minimal, policy-enforced Stellar transaction signer that runs inside a [Phala](https://phala.network) Confidential VM (Intel TDX enclave). Private keys are derived from the TEE hardware root and never leave the enclave.

## How It Works

```
User/Bot → POST /sign { txXdr } → TEE decodes XDR → checks policy → signs → returns signature
```

1. **No stored secrets** — the master seed is derived from the TEE hardware root via [dstack](https://docs.phala.com/dstack/overview) at startup. Deterministic across restarts.
2. **Per-user keys** — each `userId` gets a unique ed25519 keypair derived from the master seed. Same userId always produces the same Stellar G-address.
3. **Policy enforcement** — the signer decodes the full transaction XDR and inspects every operation before signing. Disallowed operations (payments, signer changes, account merges) are rejected with 403 Forbidden.
4. **Dual-mode signing** — policy-enforced `/sign` for trading keys, raw `/sign-raw` for general-purpose keys (session signers, deployers, paymasters) where on-chain policies provide the security boundary.

## Key Derivation

```
dstack hardware root
  → GetKey("lumenbro-tee-signer/master-seed") → 32-byte master seed
    → SHA-512(seed || "lumenbro-tee-v1" || userId) → per-user ed25519 keypair
```

Keys are deterministic: same CVM + same userId = same keypair, every time. No key storage, no database.

## API

| Endpoint | Auth | Description |
|----------|------|-------------|
| `GET /health` | No | Status, version, uptime |
| `GET /ping` | No | Latency test |
| `GET /pubkey?userId=X` | Bearer | Derive public key for userId |
| `POST /sign` | Bearer | Policy-checked signing (decodes XDR, inspects ops) |
| `POST /sign-raw` | Bearer | Raw hash signing (blocked for policy-protected keys) |
| `POST /derive-batch` | Bearer | Bulk key derivation |

### POST /sign (policy-enforced)

```json
{
  "userId": "sdex-mm-shx",
  "txXdr": "<base64 TransactionEnvelope XDR>",
  "networkPassphrase": "Public Global Stellar Network ; September 2015"
}
```

**Allowed operations:** ManageSellOffer, ManageBuyOffer, CreatePassiveSellOffer, PathPaymentStrictSend/Receive (self-swaps only), ChangeTrust.

**Denied:** Payment, SetOptions, AccountMerge, CreateAccount, and all others.

### POST /sign-raw (general-purpose)

```json
{
  "userId": "session-user-123",
  "txHash": "abcdef0123456789...64hexchars"
}
```

Blocked for policy-protected userId prefixes (e.g., `sdex-mm-*`).

## Security Model

| Threat | Mitigation |
|--------|-----------|
| AUTH_SECRET leaked | Attacker can place/cancel orders but **cannot move funds** (policy blocks payments, setOptions, accountMerge) |
| CVM host compromise | Intel TDX encrypts guest memory; host cannot read keys |
| Binary tampered | Different code hash = different dstack-derived keys = signatures rejected on-chain |
| Key extraction | Private keys exist only in enclave memory; dstack never exposes the hardware root |

For general-purpose keys (`/sign-raw`), security comes from on-chain policy contracts (e.g., DailySpend) or multi-sig, not TEE inspection.

## Tech Stack

- **Rust** (axum + tokio + ed25519-dalek + sha2 + stellar-xdr)
- **~1.2MB** stripped release binary
- **Zero dependencies at runtime** — statically linked crypto, no Stellar SDK needed
- **Phala CVM** on Intel TDX (dstack OS >= 0.5.7 for ed25519 key derivation)

## Attestation

The Phala CVM provides TDX attestation via the dstack `/GetQuote` endpoint, proving the signer code is running in a genuine Intel TDX enclave. This can be verified on-chain or displayed as a trust badge.

## Building

```bash
# Install Rust if needed
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Clone and build
git clone https://github.com/lumenbro/tee-signer-releases.git
cd tee-signer-releases
cargo build --release --target x86_64-unknown-linux-gnu

# Binary at: target/x86_64-unknown-linux-gnu/release/tee-signer
```

## Deploying to Phala

```bash
# Install Phala CLI
npx phala login

# Deploy (downloads binary from GitHub releases at container start)
npx phala deploy \
  --name "tee-signer" \
  --compose ./docker-compose.yml \
  -e "AUTH_SECRET=$(openssl rand -hex 32)" \
  --instance-type tdx.small \
  --wait
```

## License

MIT

---

Built by [Lumenbro](https://lumenbro.com) for the Stellar ecosystem.
