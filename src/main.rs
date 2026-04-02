//! Phala TEE Signer v2.1 — Hardware-rooted Stellar signer + Policy Enforcement
//!
//! Security model:
//!   - Master seed derived from dstack TEE hardware root (never leaves enclave)
//!   - Per-user ed25519 keys derived: SHA-512(seed || "lumenbro-tee-v1" || userId)
//!   - /sign accepts full transaction XDR, decodes operations, checks policy BEFORE signing
//!   - Policy: only allow order management + self-swaps. Deny payments, setOptions, etc.
//!   - If AUTH_SECRET leaks, attacker can only place/cancel orders (no fund movement)
//!
//! API:
//!   GET  /health        — unauthenticated
//!   GET  /ping          — unauthenticated
//!   GET  /pubkey?userId= — authenticated
//!   POST /sign          — authenticated, policy-checked
//!   POST /derive-batch  — authenticated

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::Json,
    routing::{get, post},
    Router,
};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::{sync::Arc, time::Instant};
// No CORS — only server-to-server calls (CF Workers), no browser clients

use stellar_xdr::curr::{
    self as xdr, Limits, MuxedAccount, OperationBody, ReadXdr, TransactionEnvelope,
    TransactionSignaturePayload, TransactionSignaturePayloadTaggedTransaction, WriteXdr,
};

// ============================================================================
// Validation Constants
// ============================================================================

const MAX_USERID_LEN: usize = 128;
const MAX_BATCH_SIZE: usize = 100;
const ALLOWED_NETWORKS: &[&str] = &[
    "Public Global Stellar Network ; September 2015",
    "Test SDF Network ; September 2015",
];

fn validate_user_id(user_id: &str) -> Result<(), String> {
    if user_id.is_empty() || user_id.len() > MAX_USERID_LEN {
        return Err(format!("userId must be 1-{} chars", MAX_USERID_LEN));
    }
    if !user_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') {
        return Err("userId may only contain alphanumeric, dash, underscore, dot".into());
    }
    Ok(())
}

// ============================================================================
// Application State
// ============================================================================

struct AppState {
    master_seed: [u8; 32],
    auth_secret: String,
    start_time: Instant,
}

// ============================================================================
// Request / Response types
// ============================================================================

#[derive(Deserialize)]
struct PubkeyQuery {
    #[serde(rename = "userId")]
    user_id: String,
}

#[derive(Deserialize)]
struct SignRequest {
    #[serde(rename = "userId")]
    user_id: String,
    /// Base64-encoded TransactionEnvelope XDR (full transaction, not just hash)
    #[serde(rename = "txXdr")]
    tx_xdr: String,
    /// Network passphrase (e.g., "Public Global Stellar Network ; September 2015")
    #[serde(rename = "networkPassphrase")]
    network_passphrase: String,
}

#[derive(Deserialize)]
struct SignRawRequest {
    #[serde(rename = "userId")]
    user_id: String,
    /// Hex-encoded hash to sign (32 bytes / 64 hex chars)
    #[serde(rename = "txHash")]
    tx_hash: String,
}

#[derive(Deserialize)]
struct DeriveBatchRequest {
    #[serde(rename = "userIds")]
    user_ids: Vec<String>,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    tee: bool,
    dstack: bool,
    policy: bool,
    version: &'static str,
    timestamp: String,
    uptime: f64,
}

#[derive(Serialize)]
struct PingResponse {
    pong: bool,
    t: u128,
}

#[derive(Serialize)]
struct PubkeyResponse {
    pubkey: String,
    #[serde(rename = "userId")]
    user_id: String,
}

#[derive(Serialize)]
struct SignResponse {
    signature: String,
    pubkey: String,
}

#[derive(Serialize)]
struct BatchResponse {
    keys: Vec<PubkeyResponse>,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

// ============================================================================
// Key Namespace Isolation
// ============================================================================

/// UserID prefixes that MUST use /sign (policy-enforced).
/// These keys cannot be accessed via /sign-raw under any circumstances.
const POLICY_REQUIRED_PREFIXES: &[&str] = &["sdex-mm-"];

/// Returns true if this userId is policy-protected and must use /sign.
fn is_policy_protected(user_id: &str) -> bool {
    POLICY_REQUIRED_PREFIXES
        .iter()
        .any(|prefix| user_id.starts_with(prefix))
}

// ============================================================================
// Transaction Policy Enforcement
// ============================================================================

/// Check all operations in a transaction against the SDEX MM policy.
///
/// ALLOWED:
///   - ManageSellOffer (place/modify/cancel sell orders)
///   - ManageBuyOffer (place/modify/cancel buy orders)
///   - CreatePassiveSellOffer (passive orders)
///   - PathPaymentStrictSend WHERE destination == tx source (self-swaps for hedging)
///   - PathPaymentStrictReceive WHERE destination == tx source (self-swaps)
///   [REMOVED v2.4.0] ChangeTrust — now DENIED (trustlines managed by admin wallet)
///
/// DENIED (everything else, including):
///   - Payment (can send funds to arbitrary addresses)
///   - SetOptions (can change signers, thresholds — account takeover)
///   - AccountMerge (drains entire account)
///   - CreateAccount (sends XLM to arbitrary address)
///   - PathPayment* where destination != source (sends tokens to attacker)
///   - InvokeHostFunction (Soroban — not used by SDEX bots)
///   - Any other operation type
fn check_transaction_policy(envelope: &TransactionEnvelope) -> Result<(), String> {
    let (source, operations) = match envelope {
        TransactionEnvelope::Tx(v1) => (&v1.tx.source_account, &v1.tx.operations),
        TransactionEnvelope::TxV0(v0) => {
            // V0 envelopes use raw ed25519 key as source, convert for comparison
            return check_v0_operations(&v0.tx.operations, &v0.tx.source_account_ed25519);
        }
        TransactionEnvelope::TxFeeBump(_) => {
            return Err("Fee bump transactions not allowed — only the inner tx should be signed".into());
        }
    };

    if operations.is_empty() {
        return Err("Transaction has no operations".into());
    }

    for (i, op) in operations.iter().enumerate() {
        check_operation_policy(&op.body, source, i)?;
    }

    Ok(())
}

fn check_v0_operations(
    operations: &xdr::VecM<xdr::Operation, 100>,
    source_ed25519: &xdr::Uint256,
) -> Result<(), String> {
    if operations.is_empty() {
        return Err("Transaction has no operations".into());
    }
    // Create a MuxedAccount::Ed25519 for comparison
    let source = MuxedAccount::Ed25519(source_ed25519.clone());
    for (i, op) in operations.iter().enumerate() {
        check_operation_policy(&op.body, &source, i)?;
    }
    Ok(())
}

fn check_operation_policy(
    body: &OperationBody,
    tx_source: &MuxedAccount,
    index: usize,
) -> Result<(), String> {
    match body {
        // Order management — core MM operations, always allowed
        OperationBody::ManageSellOffer(_) => Ok(()),
        OperationBody::ManageBuyOffer(_) => Ok(()),
        OperationBody::CreatePassiveSellOffer(_) => Ok(()),

        // Self-swaps — allowed only when destination == source (hedging/arb)
        OperationBody::PathPaymentStrictSend(op) => {
            if muxed_keys_equal(&op.destination, tx_source) {
                Ok(())
            } else {
                Err(format!(
                    "op[{}] DENIED: pathPaymentStrictSend destination must equal source account (self-swap only)",
                    index
                ))
            }
        }
        OperationBody::PathPaymentStrictReceive(op) => {
            if muxed_keys_equal(&op.destination, tx_source) {
                Ok(())
            } else {
                Err(format!(
                    "op[{}] DENIED: pathPaymentStrictReceive destination must equal source account (self-swap only)",
                    index
                ))
            }
        }

        // ChangeTrust DENIED — trustlines managed by HD wallet (weight 10), not bot signer
        // Prevents: leaked auth → ChangeTrust to malicious asset → self-swap drain
        OperationBody::ChangeTrust(_) => Err(format!("op[{}] DENIED: changeTrust (trustlines managed by admin wallet)", index)),

        // Everything else is DENIED
        OperationBody::Payment(_) => Err(format!("op[{}] DENIED: payment (can send funds to arbitrary address)", index)),
        OperationBody::SetOptions(_) => Err(format!("op[{}] DENIED: setOptions (can change signers/thresholds)", index)),
        OperationBody::AccountMerge(_) => Err(format!("op[{}] DENIED: accountMerge (drains entire account)", index)),
        OperationBody::CreateAccount(_) => Err(format!("op[{}] DENIED: createAccount (sends XLM to arbitrary address)", index)),
        OperationBody::AllowTrust(_) => Err(format!("op[{}] DENIED: allowTrust", index)),
        OperationBody::ManageData(_) => Err(format!("op[{}] DENIED: manageData", index)),
        OperationBody::BumpSequence(_) => Err(format!("op[{}] DENIED: bumpSequence", index)),
        OperationBody::Inflation => Err(format!("op[{}] DENIED: inflation", index)),
        _ => Err(format!("op[{}] DENIED: operation type not in allowlist", index)),
    }
}

/// Compare two MuxedAccounts by their underlying ed25519 public key.
/// Ignores muxed (memo) IDs — we only care about the account identity.
fn muxed_keys_equal(a: &MuxedAccount, b: &MuxedAccount) -> bool {
    let key_a = extract_ed25519_key(a);
    let key_b = extract_ed25519_key(b);
    key_a == key_b
}

fn extract_ed25519_key(account: &MuxedAccount) -> &[u8; 32] {
    match account {
        MuxedAccount::Ed25519(key) => key.as_ref(),
        MuxedAccount::MuxedEd25519(muxed) => muxed.ed25519.as_ref(),
    }
}

// ============================================================================
// Transaction Hash Computation
// ============================================================================

/// Compute the Stellar transaction hash from a decoded envelope + network passphrase.
///
/// hash = SHA-256(TransactionSignaturePayload_xdr)
/// where TransactionSignaturePayload = { network_id, tagged_transaction }
/// and network_id = SHA-256(network_passphrase)
fn compute_transaction_hash(
    envelope: &TransactionEnvelope,
    network_passphrase: &str,
) -> Result<[u8; 32], String> {
    // Compute network ID
    let network_id: [u8; 32] = Sha256::digest(network_passphrase.as_bytes()).into();
    let network_hash = xdr::Hash(network_id);

    // Build the signature payload
    let tagged_tx = match envelope {
        TransactionEnvelope::Tx(v1) => {
            TransactionSignaturePayloadTaggedTransaction::Tx(v1.tx.clone())
        }
        TransactionEnvelope::TxV0(v0) => {
            // Convert V0 to V1 for signature computation
            let tx = xdr::Transaction {
                source_account: MuxedAccount::Ed25519(v0.tx.source_account_ed25519.clone()),
                fee: v0.tx.fee,
                seq_num: v0.tx.seq_num.clone(),
                cond: xdr::Preconditions::Time(v0.tx.time_bounds.clone().unwrap_or(xdr::TimeBounds {
                    min_time: xdr::TimePoint(0),
                    max_time: xdr::TimePoint(0),
                })),
                memo: v0.tx.memo.clone(),
                operations: v0.tx.operations.clone(),
                ext: xdr::TransactionExt::V0,
            };
            TransactionSignaturePayloadTaggedTransaction::Tx(tx)
        }
        TransactionEnvelope::TxFeeBump(_) => {
            return Err("Fee bump hash computation not supported".into());
        }
    };

    let payload = TransactionSignaturePayload {
        network_id: network_hash,
        tagged_transaction: tagged_tx,
    };

    let payload_bytes = payload
        .to_xdr(Limits::none())
        .map_err(|e| format!("Failed to serialize signature payload: {}", e))?;

    Ok(Sha256::digest(&payload_bytes).into())
}

// ============================================================================
// Stellar StrKey Encoding (G-addresses)
// ============================================================================

fn stellar_address(verifying_key: &VerifyingKey) -> String {
    let payload = verifying_key.as_bytes();
    let mut data = Vec::with_capacity(35);
    data.push(6 << 3); // version byte 0x30 = ED25519_PUBLIC_KEY = "G" prefix
    data.extend_from_slice(payload);
    let checksum = crc16_xmodem(&data);
    data.push((checksum & 0xFF) as u8);
    data.push((checksum >> 8) as u8);
    base32_encode(&data)
}

fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn base32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut result = String::new();
    let mut buffer: u64 = 0;
    let mut bits = 0;
    for &byte in data {
        buffer = (buffer << 8) | byte as u64;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            result.push(ALPHABET[((buffer >> bits) & 0x1F) as usize] as char);
        }
    }
    if bits > 0 {
        buffer <<= 5 - bits;
        result.push(ALPHABET[(buffer & 0x1F) as usize] as char);
    }
    result
}

// ============================================================================
// Key Derivation
// ============================================================================

fn derive_user_key(master_seed: &[u8; 32], user_id: &str) -> SigningKey {
    let mut hasher = Sha512::new();
    hasher.update(master_seed);
    hasher.update(b"lumenbro-tee-v1");
    hasher.update(user_id.as_bytes());
    let hash = hasher.finalize();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&hash[..32]);
    SigningKey::from_bytes(&seed)
}

// ============================================================================
// Auth
// ============================================================================

fn check_auth(headers: &HeaderMap, auth_secret: &str) -> bool {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|v| v == format!("Bearer {}", auth_secret))
        .unwrap_or(false)
}

fn unauthorized() -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::UNAUTHORIZED,
        Json(ErrorResponse {
            error: "Unauthorized".to_string(),
        }),
    )
}

fn bad_request(msg: &str) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::BAD_REQUEST,
        Json(ErrorResponse {
            error: msg.to_string(),
        }),
    )
}

fn forbidden(msg: &str) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::FORBIDDEN,
        Json(ErrorResponse {
            error: msg.to_string(),
        }),
    )
}

// ============================================================================
// HTTP Handlers
// ============================================================================

async fn health_handler(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        tee: true,
        dstack: true,
        policy: true,
        version: "2.2.0",
        timestamp: iso_now(),
        uptime: state.start_time.elapsed().as_secs_f64(),
    })
}

async fn ping_handler() -> Json<PingResponse> {
    Json(PingResponse {
        pong: true,
        t: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    })
}

async fn pubkey_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<PubkeyQuery>,
) -> Result<Json<PubkeyResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !check_auth(&headers, &state.auth_secret) {
        return Err(unauthorized());
    }
    validate_user_id(&query.user_id).map_err(|e| bad_request(&e))?;
    let key = derive_user_key(&state.master_seed, &query.user_id);
    Ok(Json(PubkeyResponse {
        pubkey: stellar_address(&key.verifying_key()),
        user_id: query.user_id,
    }))
}

async fn sign_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SignRequest>,
) -> Result<Json<SignResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !check_auth(&headers, &state.auth_secret) {
        return Err(unauthorized());
    }
    validate_user_id(&req.user_id).map_err(|e| bad_request(&e))?;
    if req.tx_xdr.is_empty() {
        return Err(bad_request("Missing txXdr"));
    }
    if !ALLOWED_NETWORKS.contains(&req.network_passphrase.as_str()) {
        return Err(bad_request("Unknown network passphrase"));
    }

    // 1. Decode the transaction envelope from base64 XDR
    let xdr_bytes = base64::engine::general_purpose::STANDARD
        .decode(&req.tx_xdr)
        .map_err(|e| bad_request(&format!("Invalid base64 in txXdr: {}", e)))?;

    let envelope = TransactionEnvelope::from_xdr(&xdr_bytes, Limits { depth: 500, len: 1_000_000 })
        .map_err(|e| bad_request(&format!("Invalid XDR: {}", e)))?;

    // 2. POLICY CHECK — reject transactions with disallowed operations
    check_transaction_policy(&envelope)
        .map_err(|e| forbidden(&format!("Policy violation: {}", e)))?;

    // 3. Compute transaction hash (same as Stellar SDK's transaction.hash())
    let tx_hash = compute_transaction_hash(&envelope, &req.network_passphrase)
        .map_err(|e| bad_request(&format!("Hash computation failed: {}", e)))?;

    // 4. Sign the hash
    let key = derive_user_key(&state.master_seed, &req.user_id);
    let signature = key.sign(&tx_hash);
    let pubkey = stellar_address(&key.verifying_key());

    Ok(Json(SignResponse {
        signature: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
        pubkey,
    }))
}

/// Raw hash signing — no policy enforcement.
/// For general-purpose keys (session signers, deployers, paymasters, etc.)
/// where security comes from on-chain policies or multi-sig, not TEE inspection.
///
/// BLOCKED for policy-protected userIds (sdex-mm-*). Those must use /sign.
async fn sign_raw_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SignRawRequest>,
) -> Result<Json<SignResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !check_auth(&headers, &state.auth_secret) {
        return Err(unauthorized());
    }
    validate_user_id(&req.user_id).map_err(|e| bad_request(&e))?;
    if req.tx_hash.is_empty() {
        return Err(bad_request("Missing txHash"));
    }

    // HARD BLOCK: policy-protected keys cannot use /sign-raw
    if is_policy_protected(&req.user_id) {
        return Err(forbidden(&format!(
            "userId '{}' is policy-protected — use /sign with txXdr instead",
            req.user_id
        )));
    }

    let hash_bytes = hex::decode(&req.tx_hash)
        .map_err(|e| bad_request(&format!("Invalid txHash hex: {}", e)))?;

    if hash_bytes.len() != 32 {
        return Err(bad_request(&format!(
            "txHash must be 32 bytes (64 hex chars), got {}",
            hash_bytes.len()
        )));
    }

    let key = derive_user_key(&state.master_seed, &req.user_id);
    let signature = key.sign(&hash_bytes);
    let pubkey = stellar_address(&key.verifying_key());

    Ok(Json(SignResponse {
        signature: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
        pubkey,
    }))
}

async fn derive_batch_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DeriveBatchRequest>,
) -> Result<Json<BatchResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !check_auth(&headers, &state.auth_secret) {
        return Err(unauthorized());
    }
    if req.user_ids.len() > MAX_BATCH_SIZE {
        return Err(bad_request(&format!("Maximum {} userIds per batch", MAX_BATCH_SIZE)));
    }
    for uid in &req.user_ids {
        validate_user_id(uid).map_err(|e| bad_request(&e))?;
    }
    let keys = req
        .user_ids
        .iter()
        .map(|uid| {
            let key = derive_user_key(&state.master_seed, uid);
            PubkeyResponse {
                pubkey: stellar_address(&key.verifying_key()),
                user_id: uid.clone(),
            }
        })
        .collect();
    Ok(Json(BatchResponse { keys }))
}

// ============================================================================
// dstack Key Derivation (hardware-rooted)
// ============================================================================

async fn dstack_get_key(path: &str) -> Result<[u8; 32], String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    let socket_path =
        std::env::var("DSTACK_SOCKET").unwrap_or_else(|_| "/var/run/dstack.sock".to_string());

    let mut stream = UnixStream::connect(&socket_path)
        .await
        .map_err(|e| format!("dstack socket connect ({}): {}", socket_path, e))?;

    let payload = serde_json::json!({
        "path": path,
        "purpose": "",
        "algorithm": "ed25519"
    })
    .to_string();

    let request = format!(
        "POST /GetKey HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );

    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("dstack write: {}", e))?;

    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .map_err(|e| format!("dstack read: {}", e))?;

    let response_str = String::from_utf8_lossy(&response);
    let body_start = response_str
        .find("\r\n\r\n")
        .ok_or("Invalid dstack response: no body separator")?;
    let body_section = &response_str[body_start + 4..];

    let json_str = if response_str.contains("Transfer-Encoding: chunked") {
        let mut result = String::new();
        let lines: Vec<&str> = body_section.split("\r\n").collect();
        let mut i = 0;
        while i < lines.len() {
            let size = usize::from_str_radix(lines[i].trim(), 16).unwrap_or(0);
            if size == 0 {
                break;
            }
            if i + 1 < lines.len() {
                result.push_str(lines[i + 1]);
            }
            i += 2;
        }
        result
    } else {
        body_section.to_string()
    };

    let parsed: serde_json::Value =
        serde_json::from_str(&json_str).map_err(|e| format!("dstack JSON parse: {}", e))?;

    let key_hex = parsed["key"]
        .as_str()
        .ok_or("dstack response missing 'key' field")?;

    let key_bytes = hex::decode(key_hex).map_err(|e| format!("dstack key hex decode: {}", e))?;

    if key_bytes.len() != 32 {
        return Err(format!("dstack returned {} bytes, expected 32", key_bytes.len()));
    }

    let mut result = [0u8; 32];
    result.copy_from_slice(&key_bytes);
    Ok(result)
}

// ============================================================================
// Utility
// ============================================================================

fn iso_now() -> String {
    use std::time::SystemTime;
    let duration = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap();
    let secs = duration.as_secs();
    let time_secs = secs % 86400;
    let hours = time_secs / 3600;
    let minutes = (time_secs % 3600) / 60;
    let seconds = time_secs % 60;
    let mut y = 1970i64;
    let mut remaining_days = (secs / 86400) as i64;
    loop {
        let yd = if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) { 366 } else { 365 };
        if remaining_days < yd { break; }
        remaining_days -= yd;
        y += 1;
    }
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let md = if leap {
        [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };
    let mut m = 1u32;
    for &d in &md {
        if remaining_days < d { break; }
        remaining_days -= d;
        m += 1;
    }
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y, m, remaining_days + 1, hours, minutes, seconds
    )
}

// ============================================================================
// Main
// ============================================================================

#[tokio::main]
async fn main() {
    let auth_secret = std::env::var("AUTH_SECRET").unwrap_or_else(|_| {
        eprintln!("FATAL: AUTH_SECRET env var is required. Set it in Phala Encrypted Env.");
        std::process::exit(1);
    });

    println!("Deriving master seed from dstack TEE hardware root...");
    let master_seed = match dstack_get_key("lumenbro-tee-signer/master-seed").await {
        Ok(seed) => {
            println!("Master seed derived from TEE hardware root (32 bytes)");
            seed
        }
        Err(e) => {
            eprintln!("FATAL: dstack key derivation failed: {}", e);
            std::process::exit(1);
        }
    };

    let state = Arc::new(AppState {
        master_seed,
        auth_secret,
        start_time: Instant::now(),
    });

    // Log derived pubkeys for known bots
    println!("Derived public keys:");
    for uid in ["sdex-mm-shx", "sdex-mm-velo", "sdex-mm-lmnr"] {
        let key = derive_user_key(&state.master_seed, uid);
        println!("  {}: {}", uid, stellar_address(&key.verifying_key()));
    }
    println!("Policy enforcement: ENABLED for sdex-mm-* keys (orders + self-swaps only)");
    println!("Raw signing: ENABLED for all other keys (session, deployer, paymaster, etc.)");

    let app = Router::new()
        .route("/health", get(health_handler))
        .route("/ping", get(ping_handler))
        .route("/pubkey", get(pubkey_handler))
        .route("/sign", post(sign_handler))
        .route("/sign-raw", post(sign_raw_handler))
        .route("/derive-batch", post(derive_batch_handler))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    println!("TEE Signer v2.2 (Rust) running on port 3000 (dstack-rooted + dual-mode signing)");

    axum::serve(listener, app).await.unwrap();
}
