#![deny(clippy::all)]

use std::collections::HashMap;
use std::path::Path;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex, OnceLock,
};
use std::thread;
use std::time::{Duration, Instant};

use ark_ff::{BigInteger, PrimeField};
use napi_derive::napi;
use sha2::{Digest, Sha256};
use zkap_zkp_core::{
    generate_anchor as service_generate_anchor, generate_audience_hashes, generate_issuer_key_hash,
    generate_poseidon_hash, prove_bundles, verify as service_verify, AnchorSecret,
    ApplicationError, ArtifactLoadTiming, ArtifactSet, AudienceHashRequest, CircuitConfig,
    GenerateAnchorRequest, HashRequest, IssuerKeyHashRequest, Manifest, ProveCredential,
    ProveRequest, ProveResponse, WitnessBundle, F,
};

struct CachedWitnessModule {
    engine: wasmtime::Engine,
    module: wasmtime::Module,
}

/// Stable machine-readable error code carried to JS as `error.code`.
///
/// `GenericFailure` preserves the pre-0.1.13 default napi code for errors
/// that don't classify. Mirrors `error_code` in packages/sdk-wasm/src/lib.rs
/// — keep the two in sync (locked by the shared golden tests in
/// golden/anchor-vectors.json).
pub enum ZkpErrorCode {
    NoValidSelector,
    DimensionMismatch,
    InvalidInput,
    ReleasePinMismatch,
    GenericFailure,
}

impl AsRef<str> for ZkpErrorCode {
    fn as_ref(&self) -> &str {
        match self {
            ZkpErrorCode::NoValidSelector => "NO_VALID_SELECTOR",
            ZkpErrorCode::DimensionMismatch => "DIMENSION_MISMATCH",
            ZkpErrorCode::InvalidInput => "INVALID_INPUT",
            ZkpErrorCode::ReleasePinMismatch => "RELEASE_PIN_MISMATCH",
            ZkpErrorCode::GenericFailure => "GenericFailure",
        }
    }
}

fn classify(e: &ApplicationError) -> ZkpErrorCode {
    use ApplicationError as E;
    match e {
        E::NoValidSelector => ZkpErrorCode::NoValidSelector,
        E::AnchorDimensionMismatch { .. }
        | E::SelectorSecretCount { .. }
        | E::AnchorEvaluationCount { .. } => ZkpErrorCode::DimensionMismatch,
        E::InvalidFormat(_)
        | E::InvalidCircuitConfig(_)
        | E::InvalidFieldElement { .. }
        | E::AudienceLimitExceeded { .. }
        | E::InvalidClaimValue { .. }
        | E::InvalidBase64(_)
        | E::InvalidRsaModulus(_)
        | E::TextEncodingError(_) => ZkpErrorCode::InvalidInput,
        _ => ZkpErrorCode::GenericFailure,
    }
}

/// Map a core error to a coded napi error. Message strings are
/// unchanged from the pre-0.1.13 `from_reason` mapping — only `code` is new.
fn app_err(e: ApplicationError) -> napi::Error<ZkpErrorCode> {
    napi::Error::new(classify(&e), e.to_string())
}

/// Classify a plain string error (e.g. from the witness_gen.wasm error
/// buffer, whose "no valid selector" report is the prover-side counterpart
/// of `derive_selector`'s exhausted search).
fn message_err(msg: String) -> napi::Error<ZkpErrorCode> {
    let code = if msg.to_ascii_lowercase().contains("no valid selector") {
        ZkpErrorCode::NoValidSelector
    } else {
        ZkpErrorCode::GenericFailure
    };
    napi::Error::new(code, msg)
}

/// Re-code an internal default-status napi error without touching its message.
fn generic_err(e: napi::Error) -> napi::Error<ZkpErrorCode> {
    napi::Error::new(ZkpErrorCode::GenericFailure, e.reason)
}

/// JS-friendly representation of a JWT credential triple.
#[napi(object)]
pub struct JsSecret {
    pub sub: String,
    pub iss: String,
    pub aud: String,
}

/// JS-friendly representation of CircuitConfig.
///
/// All u64 fields are exposed as f64 (JS number) via napi-rs automatic coercion.
/// `claims` is a list of claim name strings; `forbidden_string` is the padding sentinel.
#[napi(object)]
pub struct JsCircuitConfig {
    pub max_jwt_b64_len: f64,
    pub max_payload_b64_len: f64,
    pub max_aud_len: f64,
    pub max_exp_len: f64,
    pub max_iss_len: f64,
    pub max_nonce_len: f64,
    pub max_sub_len: f64,
    pub n: f64,
    pub k: f64,
    pub tree_height: f64,
    pub num_audience_limit: f64,
    pub claims: Vec<String>,
    pub forbidden_string: String,
}

/// Convert `JsCircuitConfig` into the native `CircuitConfig`. Every number
/// must be a non-negative safe integer, as the wasm binding requires; `as u64`
/// alone would turn 1.5 into 1 and -1 or NaN into 0.
fn js_config_to_native(c: JsCircuitConfig) -> napi::Result<CircuitConfig, ZkpErrorCode> {
    fn uint(field: &str, v: f64) -> napi::Result<u64, ZkpErrorCode> {
        const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;
        if (0.0..=MAX_SAFE_INTEGER).contains(&v) && v.fract() == 0.0 {
            return Ok(v as u64);
        }
        Err(napi::Error::new(
            ZkpErrorCode::InvalidInput,
            format!("config.{field} must be a non-negative safe integer, got {v}"),
        ))
    }
    Ok(CircuitConfig {
        max_jwt_b64_len: uint("maxJwtB64Len", c.max_jwt_b64_len)?,
        max_payload_b64_len: uint("maxPayloadB64Len", c.max_payload_b64_len)?,
        max_aud_len: uint("maxAudLen", c.max_aud_len)?,
        max_exp_len: uint("maxExpLen", c.max_exp_len)?,
        max_iss_len: uint("maxIssLen", c.max_iss_len)?,
        max_nonce_len: uint("maxNonceLen", c.max_nonce_len)?,
        max_sub_len: uint("maxSubLen", c.max_sub_len)?,
        n: uint("n", c.n)?,
        k: uint("k", c.k)?,
        tree_height: uint("treeHeight", c.tree_height)?,
        num_audience_limit: uint("numAudienceLimit", c.num_audience_limit)?,
        claims: c.claims,
        forbidden_string: c.forbidden_string,
    })
}

struct Bundle {
    artifact_set: ArtifactSet,
    ar1cs_blake3: String,
}

struct CachedProver {
    bundle: Arc<Bundle>,
    witness_gen_wasm: CachedWitnessModule,
}

#[derive(Default)]
struct BundleLoadTiming {
    manifest_ms: f64,
    artifact_load_ms: f64,
    artifacts: ArtifactLoadTiming,
}

static BUNDLE_CACHE: OnceLock<Mutex<HashMap<String, Arc<Bundle>>>> = OnceLock::new();
static PROVER_CACHE: OnceLock<Mutex<HashMap<String, Arc<CachedProver>>>> = OnceLock::new();

fn cached<T, E>(
    cache: &'static OnceLock<Mutex<HashMap<String, Arc<T>>>>,
    key: String,
    build: impl FnOnce() -> Result<T, E>,
) -> Result<(Arc<T>, bool), E> {
    let cache = cache.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(hit) = cache.lock().ok().and_then(|c| c.get(&key).cloned()) {
        return Ok((hit, true));
    }
    let value = Arc::new(build()?);
    let value = match cache.lock() {
        Ok(mut c) => c.entry(key).or_insert(value).clone(),
        Err(_) => value,
    };
    Ok((value, false))
}

fn canonical_dir(dir: &Path) -> String {
    std::fs::canonicalize(dir)
        .unwrap_or_else(|_| dir.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

fn bundle(dir: &Path) -> napi::Result<(Arc<Bundle>, Option<BundleLoadTiming>)> {
    let mut timing = BundleLoadTiming::default();
    let (bundle, hit) = cached(&BUNDLE_CACHE, canonical_dir(dir), || {
        let manifest_start = Instant::now();
        let manifest_bytes = std::fs::read(dir.join("manifest.json"))
            .map_err(|e| napi::Error::from_reason(format!("read manifest.json: {e}")))?;
        let manifest: Manifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| napi::Error::from_reason(format!("parse manifest.json: {e}")))?;
        timing.manifest_ms = elapsed_ms(manifest_start);

        let artifact_start = Instant::now();
        let (artifact_set, artifacts) = ArtifactSet::load_with_timing(&manifest, dir)
            .map_err(|e| napi::Error::from_reason(format!("ArtifactSet::load: {e}")))?;
        timing.artifact_load_ms = elapsed_ms(artifact_start);
        timing.artifacts = artifacts;
        Ok::<_, napi::Error>(Bundle {
            artifact_set,
            ar1cs_blake3: manifest.ar1cs_blake3,
        })
    })?;
    Ok((bundle, (!hit).then_some(timing)))
}

fn get_or_load_prepared_artifacts(
    dir: &Path,
    witness_gen_path: &Path,
    sidecar_path: &Path,
) -> napi::Result<(Arc<CachedProver>, f64, bool, Option<JsPrepareProverTiming>)> {
    let sidecar_id = match std::fs::read(sidecar_path) {
        Ok(bytes) => hex::encode(Sha256::digest(&bytes)),
        Err(_) => sidecar_path.to_string_lossy().into_owned(),
    };
    let total_start = Instant::now();
    let mut timing = None;
    let (prover, cached) = cached(
        &PROVER_CACHE,
        format!("{}|{sidecar_id}", canonical_dir(dir)),
        || {
            let (bundle, load) = bundle(dir)?;
            let wasm_compile_start = Instant::now();
            let wasm_bytes = zkap_zkp_prover::load_witness_gen(
                witness_gen_path,
                sidecar_path,
                &bundle.ar1cs_blake3,
            )
            .map_err(|e| napi::Error::from_reason(format!("load_witness_gen: {e}")))?;
            let witness_gen_wasm =
                compile_witness_module(&wasm_bytes).map_err(napi::Error::from_reason)?;
            timing = Some(prepare_timing(
                total_start,
                load,
                elapsed_ms(wasm_compile_start),
            ));
            Ok::<_, napi::Error>(CachedProver {
                bundle,
                witness_gen_wasm,
            })
        },
    )?;
    let load_ms = timing.as_ref().map_or(0.0, |t| t.total_ms);
    Ok((prover, load_ms, cached, timing))
}

fn compile_witness_module(wasm_bytes: &[u8]) -> Result<CachedWitnessModule, String> {
    let engine = wasmtime::Engine::default();
    let module = wasmtime::Module::from_binary(&engine, wasm_bytes)
        .map_err(|e| format!("Module::from_binary: {e}"))?;
    Ok(CachedWitnessModule { engine, module })
}

fn prepare_timing(
    total_start: Instant,
    load: Option<BundleLoadTiming>,
    wasm_compile_ms: f64,
) -> JsPrepareProverTiming {
    let load = load.unwrap_or_default();
    JsPrepareProverTiming {
        total_ms: elapsed_ms(total_start),
        manifest_ms: load.manifest_ms,
        artifact_load_ms: load.artifact_load_ms,
        ar1cs_ms: load.artifacts.ar1cs_ms,
        pk_ms: load.artifacts.pk_ms,
        vk_ms: load.artifacts.vk_ms,
        pvk_ms: load.artifacts.pvk_ms,
        circuit_config_ms: load.artifacts.circuit_config_ms,
        evm_verifier_ms: load.artifacts.evm_verifier_ms,
        wasm_compile_ms,
    }
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1_000.0
}

#[cfg(target_os = "linux")]
fn current_rss_bytes() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages = statm.split_whitespace().nth(1)?.parse::<u64>().ok()?;
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        return None;
    }
    Some(pages.saturating_mul(page_size as u64))
}

#[cfg(target_os = "macos")]
fn current_rss_bytes() -> Option<u64> {
    unsafe {
        let mut info = std::mem::MaybeUninit::<libc::mach_task_basic_info_data_t>::uninit();
        let mut count = libc::MACH_TASK_BASIC_INFO_COUNT;
        #[allow(deprecated)]
        let task = libc::mach_task_self();
        let result = libc::task_info(
            task,
            libc::MACH_TASK_BASIC_INFO,
            info.as_mut_ptr() as libc::task_info_t,
            &mut count,
        );
        if result == libc::KERN_SUCCESS {
            Some(info.assume_init().resident_size)
        } else {
            None
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn current_rss_bytes() -> Option<u64> {
    None
}

#[derive(Debug, Clone, Copy)]
struct RssStats {
    peak_mb: f64,
    delta_mb: f64,
}

fn bytes_to_mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn measure_timed_with_peak_rss<T, E>(
    f: impl FnOnce() -> Result<T, E>,
) -> (Result<T, E>, f64, Option<RssStats>) {
    let baseline = current_rss_bytes();
    let peak = Arc::new(AtomicU64::new(baseline.unwrap_or(0)));
    let running = Arc::new(AtomicBool::new(baseline.is_some()));
    let sampler = baseline.map(|_| {
        let peak = Arc::clone(&peak);
        let running = Arc::clone(&running);
        thread::spawn(move || {
            while running.load(Ordering::Relaxed) {
                if let Some(rss) = current_rss_bytes() {
                    peak.fetch_max(rss, Ordering::Relaxed);
                }
                thread::sleep(Duration::from_millis(5));
            }
        })
    });

    let start = Instant::now();
    let result = f();
    let ms = elapsed_ms(start);

    if let Some(rss) = current_rss_bytes() {
        peak.fetch_max(rss, Ordering::Relaxed);
    }
    running.store(false, Ordering::Relaxed);
    if let Some(handle) = sampler {
        let _ = handle.join();
    }

    let rss = baseline.map(|base| {
        let peak = peak.load(Ordering::Relaxed);
        RssStats {
            peak_mb: bytes_to_mib(peak),
            delta_mb: bytes_to_mib(peak.saturating_sub(base)),
        }
    });

    (result, ms, rss)
}

fn rss_peak_mb(rss: Option<RssStats>) -> Option<f64> {
    rss.map(|stats| stats.peak_mb)
}

fn rss_delta_mb(rss: Option<RssStats>) -> Option<f64> {
    rss.map(|stats| stats.delta_mb)
}

fn js_proof_request_to_native(request: JsProofRequest) -> ProveRequest {
    ProveRequest {
        random: request.random,
        h_sign_user_op: request.h_sign_user_op,
        anchor: request.anchor,
        merkle_root: request.merkle_root,
        credentials: request
            .credentials
            .into_iter()
            .map(|c| {
                ProveCredential::new(
                    c.jwt,
                    c.rsa_modulus_b64,
                    c.merkle_path,
                    c.merkle_leaf_idx as u64,
                )
            })
            .collect(),
    }
}

// ---------------------------------------------------------------------------
// generate_hash
// ---------------------------------------------------------------------------

/// Compute a Poseidon hash of one or more field-element strings (hex or decimal).
///
/// Returns the result as a 0x-prefixed hex string. An empty list is an error.
/// The hash does not bind the number of inputs: trailing zero elements are
/// not distinguished (`["5"]` and `["5", "0"]` hash alike), so fix the count
/// for each use and do not hash variable-length data with it.
#[napi]
pub fn generate_hash(messages: Vec<String>) -> napi::Result<String, ZkpErrorCode> {
    let response = generate_poseidon_hash(HashRequest {
        field_elements: messages,
    })
    .map_err(app_err)?;
    Ok(response.hash)
}

// ---------------------------------------------------------------------------
// generate_anchor
// ---------------------------------------------------------------------------

/// Result of `generate_anchor`: the polynomial evaluation points of the anchor.
#[napi(object)]
pub struct JsAnchorResult {
    /// Each evaluation point of the anchor polynomial, as a 0x-prefixed hex string.
    pub evaluations: Vec<String>,
}

/// Generate a Poseidon threshold anchor from a list of JWT credential secrets.
///
/// Returns the anchor polynomial evaluations as hex strings.
#[napi]
pub fn generate_anchor(
    config: JsCircuitConfig,
    secrets: Vec<JsSecret>,
) -> napi::Result<JsAnchorResult, ZkpErrorCode> {
    let params = js_config_to_native(config)?;
    let secrets: Vec<AnchorSecret> = secrets
        .into_iter()
        .map(|s| AnchorSecret {
            subject: s.sub,
            issuer: s.iss,
            audience: s.aud,
        })
        .collect();

    let anchor =
        service_generate_anchor(&params, GenerateAnchorRequest { secrets }).map_err(app_err)?;

    Ok(JsAnchorResult {
        evaluations: anchor.anchor_evaluations,
    })
}

// ---------------------------------------------------------------------------
// derive_selector
// ---------------------------------------------------------------------------

/// Derive the k-of-n anchor slot selector (0/1 per slot) from `k` known
/// secrets and the anchor evaluations (hex-or-decimal strings, e.g. from
/// on-chain `getAnchor()`).
///
/// Membership check for shuffled anchors whose dummy-slot preimages were
/// discarded at registration: succeeds iff the presented secrets — in their
/// slot-ascending relative order — occupy some slot combination of the
/// anchor. Errors with "No valid selector found" on mismatch.
#[napi]
pub fn derive_selector(
    config: JsCircuitConfig,
    secrets: Vec<JsSecret>,
    anchor_evaluations: Vec<String>,
) -> napi::Result<Vec<u32>, ZkpErrorCode> {
    let params = js_config_to_native(config)?;

    let secrets: Vec<AnchorSecret> = secrets
        .into_iter()
        .map(|s| AnchorSecret {
            subject: s.sub,
            issuer: s.iss,
            audience: s.aud,
        })
        .collect();

    let selector =
        zkap_zkp_core::derive_selector(&params, &secrets, &anchor_evaluations).map_err(app_err)?;

    Ok(selector.into_iter().map(u32::from).collect())
}

// ---------------------------------------------------------------------------
// generate_aud_hash
// ---------------------------------------------------------------------------

/// Result of `generate_aud_hash`.
#[napi(object)]
pub struct JsAudHashResult {
    /// Per-audience Poseidon hashes, one per slot (including padding), as hex strings.
    pub aud_hashes: Vec<String>,
    /// Combined audience-list hash as a hex string.
    pub h_aud_list: String,
}

/// Compute per-audience hashes and the combined audience-list hash.
#[napi]
pub fn generate_aud_hash(
    config: JsCircuitConfig,
    aud_list: Vec<String>,
) -> napi::Result<JsAudHashResult, ZkpErrorCode> {
    let params = js_config_to_native(config)?;
    let result = generate_audience_hashes(
        &params,
        AudienceHashRequest {
            audiences: aud_list,
        },
    )
    .map_err(app_err)?;

    Ok(JsAudHashResult {
        aud_hashes: result.audience_hashes,
        h_aud_list: result.audience_list_hash,
    })
}

// ---------------------------------------------------------------------------
// generate_leaf_hash
// ---------------------------------------------------------------------------

/// Compute the Merkle leaf hash for an issuer + RSA public-key modulus (base64-encoded).
///
/// Returns the leaf field element as a 0x-prefixed hex string.
#[napi]
pub fn generate_leaf_hash(
    config: JsCircuitConfig,
    iss: String,
    pk_b64: String,
) -> napi::Result<String, ZkpErrorCode> {
    let params = js_config_to_native(config)?;
    let response = generate_issuer_key_hash(
        &params,
        IssuerKeyHashRequest {
            issuer: iss,
            rsa_modulus_b64: pk_b64,
        },
    )
    .map_err(app_err)?;
    Ok(response.hash)
}

// ---------------------------------------------------------------------------
// Proof
// ---------------------------------------------------------------------------

/// Per-credential prove inputs (one entry per JWT in the batch).
#[napi(object)]
pub struct JsProveCredential {
    /// JWT compact serialization (`header.payload.signature`).
    pub jwt: String,
    /// Base64 of the 256-byte RSA-2048 modulus of the issuer key.
    pub rsa_modulus_b64: String,
    /// Issuer-key Merkle path as the on-chain `getMerklePath()` returns it
    /// (leaf sibling first, then bottom to top), hex/decimal field elements.
    /// `prove` reorders it for the circuit.
    pub merkle_path: Vec<String>,
    /// Merkle leaf index for this credential.
    pub merkle_leaf_idx: f64,
}

/// Inputs for `prove`.
///
/// Replaces the legacy flat per-credential vectors with the post-migration
/// shape: caller points us at the manifest-validated CRS bundle directory,
/// then supplies the `ProveRequest` fields. Hanchor and audience-list hashes
/// are computed internally.
#[napi(object)]
pub struct JsProofRequest {
    /// Directory containing `manifest.json` + the CRS bundle.
    pub manifest_dir: String,
    /// Absolute path to the app-fetched `witness_gen.wasm`, decoupled
    /// from the CRS `manifest_dir`. Verified against `witness_gen_sidecar_path`
    /// and the CRS's `ar1cs_blake3` before use.
    pub witness_gen_path: String,
    /// Absolute path to the app-fetched `witness_gen.json` sidecar for
    /// `witness_gen_path`, decoupled from the CRS `manifest_dir`.
    pub witness_gen_sidecar_path: String,
    /// Randomness salt — BLS12-381 Fr (hex/decimal).
    pub random: String,
    /// Hash of the signed user-op payload — BLS12-381 Fr (hex/decimal).
    pub h_sign_user_op: String,
    /// Anchor polynomial evaluations (length = `n - k + 1` of the bundle).
    pub anchor: Vec<String>,
    /// Issuer-key Merkle tree root — BLS12-381 Fr (hex/decimal).
    pub merkle_root: String,
    /// One entry per JWT credential; length must equal the bundle's `k`.
    pub credentials: Vec<JsProveCredential>,
}

/// Output of `prove`: Solidity-compatible proof strings and split public inputs per JWT.
#[napi(object)]
pub struct JsProofOutput {
    /// Per proof, the on-chain verifier's `uint256[16]` as `0x` + 64-hex words:
    /// A.x, A.y, B.x.c0, B.x.c1, B.y.c0, B.y.c1, C.x, C.y, each Fp as (hi, lo).
    pub proofs: Vec<Vec<String>>,
    /// Public inputs shared across all JWTs (indices 0,1,2,3,6,7), each as `0x` + 64 hex digits
    pub shared_inputs: Vec<String>,
    /// partial_rhs per JWT (index 5) as `0x` + 64 hex digits
    pub partial_rhs_list: Vec<String>,
    /// jwt_exp per JWT (index 4) as `0x` + 64 hex digits
    pub jwt_exp_list: Vec<String>,
    /// Phase timing for benchmarking. Wall-clock, nanosecond-source via
    /// `std::time::Instant`.
    pub timing: JsProveTiming,
}

/// Phase-level wall-clock breakdown of a single `prove()` call.
#[napi(object)]
pub struct JsProveTiming {
    /// Wall-clock milliseconds spent reading, hash-checking, and
    /// deserializing the manifest CRS bundle from `manifestDir`.
    pub load_ms: f64,
    /// Wall-clock milliseconds spent in witness generation inside
    /// `witness_gen.wasm`.
    pub synthesize_ms: f64,
    /// Wall-clock milliseconds spent in the selected proof-generation
    /// backend across all `k` credentials.
    pub prove_ms: f64,
    /// Wall-clock milliseconds for the full native `prove()` call,
    /// including load, request conversion, synthesis, proof generation,
    /// and output DTO construction.
    pub total_ms: f64,
    /// Peak process RSS observed during the proof phase, in MiB.
    pub proof_peak_rss_mb: Option<f64>,
    /// Peak process RSS increase over the proof phase baseline, in MiB.
    pub proof_peak_rss_delta_mb: Option<f64>,
    /// Wall-clock milliseconds spent instantiating the cached witness WASM module.
    pub wasm_instantiate_ms: Option<f64>,
    /// Wall-clock milliseconds spent inside the witness WASM call.
    pub wasm_call_ms: Option<f64>,
    /// Wall-clock milliseconds spent deserializing the witness bundles.
    pub witness_deserialize_ms: Option<f64>,
}

/// Detail timing for a cold `prepareProver(manifestDir)` load.
#[napi(object)]
pub struct JsPrepareProverTiming {
    /// Total wall-clock milliseconds spent preparing the cached prover.
    pub total_ms: f64,
    /// Time spent reading and parsing `manifest.json`.
    pub manifest_ms: f64,
    /// Total time spent in `ArtifactSet` loading.
    pub artifact_load_ms: f64,
    /// Time spent loading `circuit.ar1cs`.
    pub ar1cs_ms: f64,
    /// Time spent loading `pk.bin`.
    pub pk_ms: f64,
    /// Time spent loading `vk.bin`.
    pub vk_ms: f64,
    /// Time spent loading `pvk.bin`.
    pub pvk_ms: f64,
    /// Time spent loading `config.json`.
    pub circuit_config_ms: f64,
    /// Time spent checking the optional EVM verifier artifact.
    pub evm_verifier_ms: f64,
    /// Time spent compiling `witness_gen.wasm` into a cached wasmtime module.
    pub wasm_compile_ms: f64,
}

/// Result of `prepareProver(manifestDir)`.
#[napi(object)]
pub struct JsPrepareProverResult {
    /// Wall-clock milliseconds spent loading and preparing the prover.
    /// `0` when the manifest directory was already cached in this process.
    pub load_ms: f64,
    /// `true` when the prepared prover came from the process-local cache.
    pub cached: bool,
    /// Detail timing when this call performed a cold load.
    pub timing: Option<JsPrepareProverTiming>,
}

/// Preload and cache the manifest-backed proving artifacts for later
/// `prove()` calls in the same Node.js process.
#[napi]
pub fn prepare_prover(
    manifest_dir: String,
    witness_gen_path: String,
    witness_gen_sidecar_path: String,
) -> napi::Result<JsPrepareProverResult> {
    let dir = Path::new(&manifest_dir);
    let (_prepared, load_ms, cached, timing) = get_or_load_prepared_artifacts(
        dir,
        Path::new(&witness_gen_path),
        Path::new(&witness_gen_sidecar_path),
    )?;
    Ok(JsPrepareProverResult {
        load_ms,
        cached,
        timing,
    })
}

fn proof_output_from_response(result: ProveResponse, timing: JsProveTiming) -> JsProofOutput {
    let proofs = result
        .proofs
        .iter()
        .map(zkap_zkp_prover::proof_words)
        .collect();

    JsProofOutput {
        proofs,
        shared_inputs: vec![
            result.shared_public_inputs.hanchor,
            result.shared_public_inputs.h_a,
            result.shared_public_inputs.root,
            result.shared_public_inputs.h_sign_user_op,
            result.shared_public_inputs.lhs,
            result.shared_public_inputs.h_aud_list,
        ],
        partial_rhs_list: result.verification_rhs,
        jwt_exp_list: result.jwt_exp,
        timing,
    }
}

/// Generate Groth16 proofs.
///
/// Loads the manifest-validated CRS bundle from `request.manifest_dir`,
/// runs witness synthesis inside the release-provided `witness_gen.wasm`,
/// then routes the synthesized bundles through the
/// `zkap_zkp_core::prove_bundles` façade, which proves each bundle
/// (rayon-parallel, order-preserving) against the bundled proving key and
/// prepared matrices and assembles the canonical `ProveResponse`.
#[napi]
pub fn prove(request: JsProofRequest) -> napi::Result<JsProofOutput, ZkpErrorCode> {
    let total_start = Instant::now();
    let dir = Path::new(&request.manifest_dir);
    let (prepared, load_ms, _cached, _load_timing) = get_or_load_prepared_artifacts(
        dir,
        Path::new(&request.witness_gen_path),
        Path::new(&request.witness_gen_sidecar_path),
    )
    .map_err(generic_err)?;

    let prove_request = js_proof_request_to_native(request);

    let synth_start = Instant::now();
    let output = synthesize_via_wasm(
        &prepared.witness_gen_wasm,
        &prove_request,
        &prepared.bundle.artifact_set.cfg,
    )
    .map_err(message_err)?;
    let (bundles, wasm_timing) = (output.bundles, Some(output.timing));
    let synthesize_ms = elapsed_ms(synth_start);

    let (result, prove_ms, prove_rss) =
        measure_timed_with_peak_rss(|| prove_bundles(&prepared.bundle.artifact_set, bundles));
    let result: ProveResponse =
        result.map_err(|e| napi::Error::new(classify(&e), format!("prove_bundles: {e}")))?;

    let total_ms = elapsed_ms(total_start);
    Ok(proof_output_from_response(
        result,
        JsProveTiming {
            load_ms,
            synthesize_ms,
            prove_ms,
            total_ms,
            proof_peak_rss_mb: rss_peak_mb(prove_rss),
            proof_peak_rss_delta_mb: rss_delta_mb(prove_rss),
            wasm_instantiate_ms: wasm_timing.as_ref().map(|timing| timing.instantiate_ms),
            wasm_call_ms: wasm_timing.as_ref().map(|timing| timing.call_ms),
            witness_deserialize_ms: wasm_timing.as_ref().map(|timing| timing.deserialize_ms),
        },
    ))
}

// ---------------------------------------------------------------------------
// loadRelease
// ---------------------------------------------------------------------------

/// Inputs for `loadRelease`.
#[napi(object)]
pub struct JsLoadReleaseOpts {
    /// Absolute path to the directory containing the circuit release
    /// bundle's flat prefixed layout (e.g. `1-of-1-pk.bin`,
    /// `1-of-1-manifest.json`, `1-of-1-SHA256SUMS`, …). The witness
    /// generator is not part of it.
    pub release_dir: String,
    /// Shape of the release to stage, e.g. `"1-of-1"` or `"3-of-6"`. Any
    /// `[A-Za-z0-9._-]` name is accepted; it selects the `<shape>-`
    /// prefixed artifacts in `releaseDir`.
    pub shape: String,
    /// Digests that pin the release. With them, `loadRelease` also stages
    /// the release's `witness_gen.{wasm,json}` and returns their paths.
    pub expected: Option<JsReleasePins>,
}

/// Lowercase sha256 hex of two files in `releaseDir`. Every staged artifact
/// is checked against `<shape>-SHA256SUMS` and `witness_gen.wasm` against
/// `witness_gen.json`, so these two pin everything `prove` reads.
#[napi(object)]
pub struct JsReleasePins {
    /// sha256 of `<shape>-SHA256SUMS`.
    pub sums: String,
    /// sha256 of `witness_gen.json`.
    pub witness_gen_json: String,
}

/// Result of `loadRelease`.
///
/// The richer return shape lets callers read `circuit_id`,
/// `public_input_names`, and `setup_provenance` directly from
/// `manifestJson` without re-opening the on-disk manifest.
#[napi(object)]
pub struct JsLoadReleaseResult {
    /// Absolute path to the unprefixed staged bundle directory. Pass
    /// this as `manifest_dir` to `prove()` / `verify()`.
    pub staged_dir: String,
    /// Raw per-shape manifest.json text (already SHA-verified by the
    /// loader). Parse with `JSON.parse` on the JS side.
    pub manifest_json: String,
    /// Echoed shape post-validation (e.g. `"1-of-1"` / `"3-of-6"`).
    pub shape: String,
    /// First 16 hex of SHA256 of the per-shape `<shape>-SHA256SUMS`
    /// (cache key). Stable across re-bakes of the same release.
    pub release_sha: String,
    /// Staged `witness_gen.wasm`, when `expected` was given. Pass it to
    /// `prove` / `prepareProver`.
    pub witness_gen_path: Option<String>,
    /// Staged `witness_gen.json`, when `expected` was given.
    pub witness_gen_sidecar_path: Option<String>,
}

/// Convert the circuit release bundle's flat prefixed layout into a
/// SHA-verified unprefixed staged directory. On unix it lives under
/// `<os.tmpdir()>/zkap-release-<uid>`, which only the current user may open;
/// a staging root that is not is refused, and a staged directory group or
/// others may open is staged again.
///
/// Idempotent: a second call with the same `{ releaseDir, shape }`
/// returns the same `stagedDir` (sub-second warm-cache re-verify).
/// Concurrent calls coordinate via an `fs2` exclusive advisory lock.
///
/// Errors surface as `napi::Error` whose message starts with
/// `loadRelease:` followed by the underlying `ReleaseError` display
/// (e.g. `loadRelease: release artifact pk.bin: expected <a>, got <b>`).
/// A file that does not match `expected` has `code` `RELEASE_PIN_MISMATCH`.
#[napi]
pub fn load_release(opts: JsLoadReleaseOpts) -> napi::Result<JsLoadReleaseResult, ZkpErrorCode> {
    let pins = opts.expected.map(|p| zkap_zkp_prover::ReleasePins {
        sums: p.sums,
        witness_gen_json: p.witness_gen_json,
    });
    let loaded =
        zkap_zkp_prover::load_release(Path::new(&opts.release_dir), &opts.shape, pins.as_ref())
            .map_err(|e| {
                let code = match e {
                    zkap_zkp_prover::ReleaseError::PinMismatch { .. } => {
                        ZkpErrorCode::ReleasePinMismatch
                    }
                    _ => ZkpErrorCode::GenericFailure,
                };
                napi::Error::new(code, format!("loadRelease: {e}"))
            })?;
    let path = |p: std::path::PathBuf| p.to_string_lossy().into_owned();
    let (witness_gen_path, witness_gen_sidecar_path) = loaded
        .witness_gen
        .map(|w| (path(w.wasm), path(w.sidecar)))
        .unzip();
    Ok(JsLoadReleaseResult {
        staged_dir: path(loaded.staged_dir),
        manifest_json: loaded.manifest_json,
        shape: loaded.shape,
        release_sha: loaded.release_sha,
        witness_gen_path,
        witness_gen_sidecar_path,
    })
}

/// Per-proof verification verdict returned by `verify`.
#[napi(object)]
pub struct JsVerifyOutput {
    /// One boolean per proof in `proofOutput.proofs`, in order:
    /// `true` if `Groth16::verify_proof(&pvk, proofs[i], pub_inputs[i])`
    /// returned `Ok(true)`, otherwise `false` (verification rejected,
    /// or pairing returned a downstream error which we treat as
    /// `false` — the proof did not verify against this verifier).
    pub results: Vec<bool>,
    /// Aggregate convenience flag: `results.iter().all(|x| *x)`.
    pub all_valid: bool,
}

/// The proof fields of a `prove` output, as `verify` takes them. A full
/// `prove` output (with `timing`) is accepted as is.
#[napi(object)]
pub struct JsVerifyInput {
    /// Per proof, the 16 on-chain words `prove` returns.
    pub proofs: Vec<Vec<String>>,
    /// The 6 shared public inputs, `0x` hex.
    pub shared_inputs: Vec<String>,
    /// `partial_rhs` per proof, `0x` hex.
    pub partial_rhs_list: Vec<String>,
    /// `jwt_exp` per proof, `0x` hex.
    pub jwt_exp_list: Vec<String>,
}

/// Verify a batch of proofs produced by `prove` against `pvk.bin` of the
/// bundle at `manifestDir`. Every proof word and public input is parsed
/// first: a non-canonical Fp, a point off the BLS12-381 subgroup, an input
/// without `0x` or at or above `r`, or an empty batch is an error. The
/// bundle is loaded once per process and shared with `prove`.
#[napi]
pub fn verify(manifest_dir: String, proof_output: JsVerifyInput) -> napi::Result<JsVerifyOutput> {
    let k = proof_output.proofs.len();
    if k == 0 {
        return Err(napi::Error::from_reason(
            "verify: proof_output has no proofs",
        ));
    }
    if proof_output.partial_rhs_list.len() != k || proof_output.jwt_exp_list.len() != k {
        return Err(napi::Error::from_reason(format!(
            "proof_output shape mismatch: proofs.len()={k}, partial_rhs_list.len()={}, jwt_exp_list.len()={}",
            proof_output.partial_rhs_list.len(),
            proof_output.jwt_exp_list.len(),
        )));
    }
    let shared: [F; 6] = proof_output
        .shared_inputs
        .iter()
        .map(|s| fr_from_hex(s))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| napi::Error::from_reason(format!("parse shared_inputs: {e}")))?
        .try_into()
        .map_err(|v: Vec<F>| {
            napi::Error::from_reason(format!(
                "proof_output.shared_inputs must have 6 entries, got {}",
                v.len()
            ))
        })?;
    let batch = (0..k)
        .map(|i| {
            let proof = zkap_zkp_prover::proof_from_words(&proof_output.proofs[i])
                .map_err(|e| format!("parse proofs[{i}]: {e}"))?;
            let jwt_exp = fr_from_hex(&proof_output.jwt_exp_list[i])
                .map_err(|e| format!("parse jwt_exp_list[{i}]: {e}"))?;
            let partial_rhs = fr_from_hex(&proof_output.partial_rhs_list[i])
                .map_err(|e| format!("parse partial_rhs_list[{i}]: {e}"))?;
            let [hanchor, h_a, root, h_sign_user_op, lhs, h_aud_list] = shared;
            Ok((
                proof,
                [
                    hanchor,
                    h_a,
                    root,
                    h_sign_user_op,
                    jwt_exp,
                    partial_rhs,
                    lhs,
                    h_aud_list,
                ],
            ))
        })
        .collect::<Result<Vec<_>, String>>()
        .map_err(napi::Error::from_reason)?;

    let (bundle, _) = bundle(Path::new(&manifest_dir))?;

    let results: Vec<bool> = batch
        .iter()
        .map(|(proof, inputs)| service_verify(&bundle.artifact_set, proof, inputs).unwrap_or(false))
        .collect();
    let all_valid = results.iter().all(|x| *x);
    Ok(JsVerifyOutput { results, all_valid })
}

/// One public input from its 0x hex word, as `prove` emits it. A string
/// without the prefix is rejected rather than read as hex, so a decimal input
/// cannot pass as a different value. Rejects values >= r, as the on-chain
/// verifier does (`NonCanonicalInstance`), instead of reducing them mod r.
fn fr_from_hex(s: &str) -> Result<F, String> {
    let digits = s
        .strip_prefix("0x")
        .ok_or_else(|| format!("public input {s:?} is not a 0x hex word"))?;
    if digits.len() > 64 {
        return Err(format!("public input {s:?} exceeds 32 bytes"));
    }
    let mut be = [0u8; 32];
    hex::decode_to_slice(format!("{digits:0>64}"), &mut be)
        .map_err(|e| format!("public input {s:?}: {e}"))?;
    let fr = F::from_be_bytes_mod_order(&be);
    if fr.into_bigint().to_bytes_be() != be {
        return Err(format!("public input {s:?} is not a canonical Fr (>= r)"));
    }
    Ok(fr)
}

/// Run `synthesize_witness` inside a wasmtime instance hosting
/// `witness_gen.wasm`, decode the returned `Vec<WitnessBundle>`.
struct WasmSynthesizeOutput {
    bundles: Vec<WitnessBundle>,
    timing: WasmSynthesizeTiming,
}

struct WasmSynthesizeTiming {
    instantiate_ms: f64,
    call_ms: f64,
    deserialize_ms: f64,
}

fn synthesize_via_wasm(
    witness_module: &CachedWitnessModule,
    request: &ProveRequest,
    cfg: &CircuitConfig,
) -> Result<WasmSynthesizeOutput, String> {
    use wasmtime::{Instance, Memory, Store, TypedFunc};

    let instantiate_start = Instant::now();
    let mut store = Store::new(&witness_module.engine, ());
    let instance = Instance::new(&mut store, &witness_module.module, &[])
        .map_err(|e| format!("Instance::new: {e}"))?;
    let memory: Memory = instance
        .get_memory(&mut store, "memory")
        .ok_or_else(|| "wasm export `memory` missing".to_string())?;

    let wg_alloc: TypedFunc<u32, u32> = instance
        .get_typed_func(&mut store, "wg_alloc")
        .map_err(|e| format!("get wg_alloc: {e}"))?;
    let wg_dealloc: TypedFunc<(u32, u32), ()> = instance
        .get_typed_func(&mut store, "wg_dealloc")
        .map_err(|e| format!("get wg_dealloc: {e}"))?;
    let synth: TypedFunc<(u32, u32, u32, u32), i64> = instance
        .get_typed_func(&mut store, "synthesize_witness")
        .map_err(|e| format!("get synthesize_witness: {e}"))?;
    let out_ptr_fn: TypedFunc<(), u32> = instance
        .get_typed_func(&mut store, "wg_last_output_ptr")
        .map_err(|e| format!("get wg_last_output_ptr: {e}"))?;
    let err_ptr_fn: TypedFunc<(), u32> = instance
        .get_typed_func(&mut store, "wg_last_error_ptr")
        .map_err(|e| format!("get wg_last_error_ptr: {e}"))?;
    let err_len_fn: TypedFunc<(), u32> = instance
        .get_typed_func(&mut store, "wg_last_error_len")
        .map_err(|e| format!("get wg_last_error_len: {e}"))?;
    let instantiate_ms = elapsed_ms(instantiate_start);

    let req_json =
        serde_json::to_vec(request).map_err(|e| format!("serialize ProveRequest: {e}"))?;
    let cfg_json = serde_json::to_vec(cfg).map_err(|e| format!("serialize CircuitConfig: {e}"))?;

    let req_ptr = wg_alloc
        .call(&mut store, req_json.len() as u32)
        .map_err(|e| format!("wg_alloc(req): {e}"))?;
    let cfg_ptr = wg_alloc
        .call(&mut store, cfg_json.len() as u32)
        .map_err(|e| format!("wg_alloc(cfg): {e}"))?;

    memory
        .write(&mut store, req_ptr as usize, &req_json)
        .map_err(|e| format!("memory.write(req): {e}"))?;
    memory
        .write(&mut store, cfg_ptr as usize, &cfg_json)
        .map_err(|e| format!("memory.write(cfg): {e}"))?;

    let call_start = Instant::now();
    let n = synth
        .call(
            &mut store,
            (
                req_ptr,
                req_json.len() as u32,
                cfg_ptr,
                cfg_json.len() as u32,
            ),
        )
        .map_err(|e| format!("synthesize_witness call: {e}"))?;
    let call_ms = elapsed_ms(call_start);

    let _ = wg_dealloc.call(&mut store, (req_ptr, req_json.len() as u32));
    let _ = wg_dealloc.call(&mut store, (cfg_ptr, cfg_json.len() as u32));

    if n < 0 {
        let err_ptr = err_ptr_fn
            .call(&mut store, ())
            .map_err(|e| format!("wg_last_error_ptr: {e}"))?;
        let err_len = err_len_fn
            .call(&mut store, ())
            .map_err(|e| format!("wg_last_error_len: {e}"))?;
        let mut buf = vec![0u8; err_len as usize];
        memory
            .read(&store, err_ptr as usize, &mut buf)
            .map_err(|e| format!("memory.read(err): {e}"))?;
        return Err(format!(
            "wasm synthesize_witness reported: {}",
            String::from_utf8_lossy(&buf)
        ));
    }

    let out_ptr = out_ptr_fn
        .call(&mut store, ())
        .map_err(|e| format!("wg_last_output_ptr: {e}"))?;
    let mut out = vec![0u8; n as usize];
    memory
        .read(&store, out_ptr as usize, &mut out)
        .map_err(|e| format!("memory.read(out): {e}"))?;

    let deserialize_start = Instant::now();
    let bundles = zkap_zkp_prover::decode_witness_bundles(&out)?;
    let deserialize_ms = elapsed_ms(deserialize_start);

    Ok(WasmSynthesizeOutput {
        bundles,
        timing: WasmSynthesizeTiming {
            instantiate_ms,
            call_ms,
            deserialize_ms,
        },
    })
}
