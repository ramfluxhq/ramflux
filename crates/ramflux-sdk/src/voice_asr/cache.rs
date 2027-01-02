// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Shared local `TinyASR` model cache (`<data_root>/tinyasr/v1/`), strict `.gz` byte-length +
//! SHA-256 verification before bounded gunzip, atomic file installation, and bounded in-memory
//! loaded-model caching.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use flate2::read::GzDecoder;
use reqwest::Url;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::VoiceAsrError;
use super::manifest::{
    BASE_BUNDLE_ASSETS, DEFAULT_MODEL_BASE_URL, LANGUAGE_PACKS, LanguagePackAsset,
    MODEL_BASE_URL_ENV, ModelAsset, SILERO_VAD_ASSET, TINYLID_ASSET, TINYPAR_ASSET,
};

/// Maximum uncompressed byte budget for any single `.tzf` / `.onnx` / `.bin` / `.tpar` model
/// (`128 MiB`, preventing gzip decompression bombs).
const MAX_UNCOMPRESSED_MODEL_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum loaded `tinyasr::Models` recognizers retained in RAM across consecutive taps.
const MAX_LOADED_PACKS_IN_RAM: usize = 2;
/// Number of worker threads per `tinyasr::Models` recognition pass.
const RECOGNIZER_THREADS: usize = 2;

/// Resolved paths to the verified Base Shared Bundle files.
#[derive(Clone, Debug)]
pub(crate) struct VerifiedBaseBundle {
    pub vad: PathBuf,
    pub lid: PathBuf,
    pub par: PathBuf,
}

type AssetLockTable = Mutex<BTreeMap<PathBuf, Arc<Mutex<()>>>>;
type CachedLidAndVad = Arc<(Vec<u8>, tinyasr::lid::Model)>;

fn cache_lifecycle_lock() -> &'static RwLock<()> {
    static LOCK: OnceLock<RwLock<()>> = OnceLock::new();
    LOCK.get_or_init(|| RwLock::new(()))
}

fn asset_locks() -> &'static AssetLockTable {
    static LOCKS: OnceLock<AssetLockTable> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn lock_for_target(target: &Path) -> Arc<Mutex<()>> {
    let mut table = asset_locks().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    Arc::clone(table.entry(target.to_path_buf()).or_insert_with(|| Arc::new(Mutex::new(()))))
}

struct LoadedModelCache {
    lid_and_vad: Option<(PathBuf, CachedLidAndVad)>,
    recognizers: VecDeque<((PathBuf, String), Arc<tinyasr::Models>)>,
}

fn loaded_cache() -> &'static Mutex<LoadedModelCache> {
    static CACHE: OnceLock<Mutex<LoadedModelCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(LoadedModelCache { lid_and_vad: None, recognizers: VecDeque::new() })
    })
}

/// Clears all in-memory cached recognizer instances under `cache_dir`.
pub fn evict_loaded_models_for(cache_dir: &Path) {
    let mut guard = loaded_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.lid_and_vad.as_ref().is_some_and(|(dir, _)| dir == cache_dir) {
        guard.lid_and_vad = None;
    }
    guard.recognizers.retain(|((dir, _), _)| dir != cache_dir);
}

/// Canonical cache directory `<data_root>/tinyasr/v1`.
#[must_use]
pub fn cache_dir(data_root: &Path) -> PathBuf {
    data_root.join("tinyasr").join("v1")
}

fn ensure_cache_dir(data_root: &Path) -> Result<PathBuf, VoiceAsrError> {
    let dir = cache_dir(data_root);
    fs::create_dir_all(&dir)
        .map_err(|_| VoiceAsrError::CacheIo("cannot create tinyasr cache dir"))?;
    if let Some(parent) = dir.parent()
        && parent.file_name().is_some_and(|n| n == "tinyasr")
    {
        let _ = crate::platform::fs::set_owner_only_dir(parent);
    }
    crate::platform::fs::set_owner_only_dir(&dir)
        .map_err(|_| VoiceAsrError::CacheIo("cannot restrict tinyasr cache dir permissions"))?;
    Ok(dir)
}

fn marker_path(target: &Path) -> PathBuf {
    let mut name = target.as_os_str().to_os_string();
    name.push(".ok");
    PathBuf::from(name)
}

/// Checks whether a single `ModelAsset` is already verified and installed on disk.
#[must_use]
pub fn is_asset_installed(dir: &Path, asset: &ModelAsset) -> bool {
    let target = dir.join(asset.target_file);
    let marker = marker_path(&target);
    let Ok(meta) = fs::metadata(&target) else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_UNCOMPRESSED_MODEL_BYTES {
        return false;
    }
    let Ok(stamp) = fs::read_to_string(&marker) else {
        return false;
    };
    let expected_stamp = format!("{}:{}", asset.gz_sha256_hex, meta.len());
    stamp.trim() == expected_stamp
}

/// Returns whether all 3 Base Shared Bundle files are verified and present in `<data_root>/tinyasr/v1/`.
#[must_use]
pub fn is_base_bundle_installed(data_root: &Path) -> bool {
    let dir = cache_dir(data_root);
    BASE_BUNDLE_ASSETS.iter().all(|asset| is_asset_installed(&dir, asset))
}

/// Returns the sorted set of installed & verified `.tzf` pack IDs under `<data_root>/tinyasr/v1/`.
#[must_use]
pub fn installed_pack_ids(data_root: &Path) -> BTreeSet<String> {
    let dir = cache_dir(data_root);
    let mut installed = BTreeSet::new();
    for pack in &LANGUAGE_PACKS {
        if is_asset_installed(&dir, &pack.asset) {
            installed.insert(pack.pack_id.to_owned());
        }
    }
    installed
}

/// JSON payload for `voice.asr_models.status`.
pub fn models_status_json(data_root: &Path) -> Value {
    let dir = cache_dir(data_root);
    let base_ready = BASE_BUNDLE_ASSETS.iter().all(|asset| is_asset_installed(&dir, asset));
    let mut installed_packs = Vec::new();
    for pack in &LANGUAGE_PACKS {
        if is_asset_installed(&dir, &pack.asset) {
            installed_packs.push(pack.pack_id.to_owned());
        }
    }
    let total_bytes = directory_file_bytes(&dir);
    json!({
        "cache_dir": dir.to_string_lossy(),
        "base_ready": base_ready,
        "installed_packs": installed_packs,
        "total_bytes": total_bytes,
    })
}

/// Deletes all cached `TinyASR` files under `<data_root>/tinyasr/v1/` (`voice.asr_models.clear`).
///
/// # Errors
/// Returns [`VoiceAsrError::CacheIo`] if removing existing cache files fails.
pub fn clear_models_json(data_root: &Path) -> Result<Value, VoiceAsrError> {
    let _lifecycle =
        cache_lifecycle_lock().write().unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = cache_dir(data_root);
    evict_loaded_models_for(&dir);
    if !dir.exists() {
        return Ok(json!({
            "cleared_bytes": 0_u64,
            "installed_packs": [],
        }));
    }
    let mut cleared_bytes = 0_u64;
    let entries =
        fs::read_dir(&dir).map_err(|_| VoiceAsrError::CacheIo("cannot read tinyasr cache dir"))?;
    for entry in entries {
        let entry =
            entry.map_err(|_| VoiceAsrError::CacheIo("cannot inspect tinyasr cache entry"))?;
        let path = entry.path();
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                let is_aux = path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.starts_with(".tmp-")
                        || Path::new(n)
                            .extension()
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("ok"))
                });
                if !is_aux {
                    cleared_bytes = cleared_bytes.saturating_add(meta.len());
                }
                fs::remove_file(&path)
                    .map_err(|_| VoiceAsrError::CacheIo("cannot remove tinyasr cached file"))?;
            } else if meta.is_dir() {
                fs::remove_dir_all(&path)
                    .map_err(|_| VoiceAsrError::CacheIo("cannot remove tinyasr cached subdir"))?;
            }
        }
    }
    Ok(json!({
        "cleared_bytes": cleared_bytes,
        "installed_packs": [],
    }))
}

fn directory_file_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut sum = 0_u64;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            n.starts_with(".tmp-")
                || Path::new(n).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("ok"))
        }) {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && meta.is_file()
        {
            sum = sum.saturating_add(meta.len());
        }
    }
    sum
}

fn is_public_ipv4(ip: std::net::Ipv4Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !ip.is_broadcast()
        && !ip.is_multicast()
}

fn is_public_https_target(url: &Url) -> bool {
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(raw_host) = url.host_str() else {
        return false;
    };
    if let Some(v6_str) = raw_host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let Ok(ip) = v6_str.parse::<std::net::Ipv6Addr>() else {
            return false;
        };
        if let Some(mapped_v4) = ip.to_ipv4_mapped() {
            return is_public_ipv4(mapped_v4);
        }
        return !ip.is_loopback()
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !ip.is_unique_local()
            && !ip.is_unicast_link_local();
    }
    if let Ok(ip) = raw_host.parse::<std::net::Ipv4Addr>() {
        return is_public_ipv4(ip);
    }
    let lower = raw_host.trim_end_matches('.').to_ascii_lowercase();
    let tld = lower.rsplit('.').next().unwrap_or("");
    !lower.is_empty() && lower != "localhost" && !matches!(tld, "localhost" | "local" | "internal")
}

#[cfg(test)]
fn is_strict_loopback_http_target(url: &Url) -> bool {
    if url.scheme() != "http" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(raw_host) = url.host_str() else {
        return false;
    };
    if let Some(v6_str) = raw_host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return v6_str.parse::<std::net::Ipv6Addr>() == Ok(std::net::Ipv6Addr::LOCALHOST);
    }
    if let Ok(ip) = raw_host.parse::<std::net::Ipv4Addr>() {
        return ip == std::net::Ipv4Addr::LOCALHOST;
    }
    raw_host.eq_ignore_ascii_case("localhost")
}

/// Resolves and strictly validates the effective model download base URL using RFC 3986 parsing
/// (`reqwest::Url`), rejecting userinfo, queries, fragments, private/loopback SSRF hosts, and
/// restricting caller overrides / loopback `http://` / `file://` to `#[cfg(test)]`.
pub fn resolve_base_url(override_url: Option<&str>) -> Result<String, VoiceAsrError> {
    #[cfg(not(test))]
    if override_url.map(str::trim).is_some_and(|s| !s.is_empty()) {
        return Err(VoiceAsrError::ModelDownloadFailed(
            "caller model_base_url override is disabled in production",
        ));
    }

    let candidate = match override_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(explicit) => explicit.to_owned(),
        None => match std::env::var(MODEL_BASE_URL_ENV) {
            Ok(env_val) if !env_val.trim().is_empty() => env_val.trim().to_owned(),
            _ => DEFAULT_MODEL_BASE_URL.to_owned(),
        },
    };
    validate_and_normalize_base_url(&candidate)
}

fn validate_and_normalize_base_url(candidate: &str) -> Result<String, VoiceAsrError> {
    let trimmed = candidate.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed)
        .map_err(|_| VoiceAsrError::ModelDownloadFailed("malformed ASR model_base_url"))?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(VoiceAsrError::ModelDownloadFailed(
            "ASR model_base_url must not contain userinfo, query parameters, or fragments",
        ));
    }
    match parsed.scheme() {
        "https" if is_public_https_target(&parsed) => {
            Ok(parsed.as_str().trim_end_matches('/').to_owned())
        }
        #[cfg(test)]
        "http" if is_strict_loopback_http_target(&parsed) => {
            Ok(parsed.as_str().trim_end_matches('/').to_owned())
        }
        #[cfg(test)]
        "file" if parsed.host_str().is_none_or(str::is_empty) && parsed.to_file_path().is_ok() => {
            Ok(parsed.as_str().trim_end_matches('/').to_owned())
        }
        _ => Err(VoiceAsrError::ModelDownloadFailed(
            "model_base_url must use a public https:// host (or loopback http:// / file:// in tests)",
        )),
    }
}

/// Ensures all 3 Base Shared Bundle files exist & match their pinned `.gz` SHA-256 digests.
pub fn ensure_base_bundle(
    data_root: &Path,
    base_url: &str,
) -> Result<VerifiedBaseBundle, VoiceAsrError> {
    let normalized = validate_and_normalize_base_url(base_url)?;
    let dir = ensure_cache_dir(data_root)?;
    let vad = ensure_single_asset(&dir, &SILERO_VAD_ASSET, &normalized)?;
    let lid = ensure_single_asset(&dir, &TINYLID_ASSET, &normalized)?;
    let par = ensure_single_asset(&dir, &TINYPAR_ASSET, &normalized)?;
    Ok(VerifiedBaseBundle { vad, lid, par })
}

/// Ensures a specific `.tzf.gz` language pack is downloaded, SHA-256 verified, and gunzipped.
pub fn ensure_language_pack(
    data_root: &Path,
    pack: &LanguagePackAsset,
    base_url: &str,
) -> Result<PathBuf, VoiceAsrError> {
    let normalized = validate_and_normalize_base_url(base_url)?;
    let dir = ensure_cache_dir(data_root)?;
    ensure_single_asset(&dir, &pack.asset, &normalized)
}

fn ensure_single_asset(
    dir: &Path,
    asset: &ModelAsset,
    base_url: &str,
) -> Result<PathBuf, VoiceAsrError> {
    let _lifecycle =
        cache_lifecycle_lock().read().unwrap_or_else(std::sync::PoisonError::into_inner);
    let target = dir.join(asset.target_file);
    let lock = lock_for_target(&target);
    let _guard = lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if is_asset_installed(dir, asset) {
        return Ok(target);
    }

    let compressed = fetch_compressed_asset(base_url, asset)?;
    verify_compressed_digest(&compressed, asset)?;

    let mut nonce = [0_u8; 8];
    let _ = getrandom::fill(&mut nonce);
    let nonce_hex = encode_hex(&nonce);
    let pid = std::process::id();
    let tmp_path = dir.join(format!(".tmp-{}-{pid}-{nonce_hex}", asset.target_file));
    let write_res = gunzip_bounded_to_temp(&compressed, &tmp_path);
    let uncompressed_len = match write_res {
        Ok(len) => len,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };
    let _ = crate::platform::fs::set_owner_only_file(&tmp_path);

    if let Err(_err) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(VoiceAsrError::CacheIo("atomic rename of verified ASR model failed"));
    }
    let marker = marker_path(&target);
    let marker_tmp = dir.join(format!(".tmp-{}.ok-{pid}-{nonce_hex}", asset.target_file));
    let stamp = format!("{}:{}", asset.gz_sha256_hex, uncompressed_len);
    if write_owner_only_temp(&marker_tmp, stamp.as_bytes()).is_err()
        || fs::rename(&marker_tmp, &marker).is_err()
    {
        let _ = fs::remove_file(&marker_tmp);
        let _ = fs::remove_file(&target);
        let _ = fs::remove_file(&marker);
        return Err(VoiceAsrError::CacheIo("failed writing ASR verification stamp"));
    }
    Ok(target)
}

fn write_owner_only_temp(tmp_path: &Path, bytes: &[u8]) -> Result<(), VoiceAsrError> {
    let mut file = open_temp_file(tmp_path)?;
    file.write_all(bytes)
        .map_err(|_| VoiceAsrError::CacheIo("failed writing ASR stamp temp file"))?;
    file.sync_all().map_err(|_| VoiceAsrError::CacheIo("failed fsyncing ASR stamp temp file"))?;
    let _ = crate::platform::fs::set_owner_only_file(tmp_path);
    Ok(())
}

fn fetch_compressed_asset(base_url: &str, asset: &ModelAsset) -> Result<Vec<u8>, VoiceAsrError> {
    let normalized = validate_and_normalize_base_url(base_url)?;
    let parsed_base = Url::parse(&normalized)
        .map_err(|_| VoiceAsrError::ModelDownloadFailed("malformed ASR base URL"))?;
    let max_read = asset.compressed_bytes.saturating_add(1);

    #[cfg(test)]
    if parsed_base.scheme() == "file" {
        let local_dir = parsed_base.to_file_path().map_err(|()| {
            VoiceAsrError::ModelDownloadFailed("invalid file:// ASR model directory")
        })?;
        let src_path = local_dir.join(asset.gz_file);
        let file = File::open(&src_path).map_err(|_| {
            VoiceAsrError::ModelDownloadFailed("local file:// ASR model archive not found")
        })?;
        let cap = usize::try_from(asset.compressed_bytes)
            .map_err(|_| VoiceAsrError::ModelIntegrityFailed)?;
        let mut out = Vec::with_capacity(cap.min(64 * 1024 * 1024));
        file.take(max_read)
            .read_to_end(&mut out)
            .map_err(|_| VoiceAsrError::ModelDownloadFailed("failed reading local ASR model"))?;
        return Ok(out);
    }

    let url_str = format!("{}/{}", normalized.trim_end_matches('/'), asset.gz_file);
    let parsed_url = Url::parse(&url_str)
        .map_err(|_| VoiceAsrError::ModelDownloadFailed("malformed ASR asset URL"))?;
    if !parsed_url.username().is_empty()
        || parsed_url.password().is_some()
        || parsed_url.query().is_some()
        || parsed_url.fragment().is_some()
    {
        return Err(VoiceAsrError::ModelDownloadFailed("invalid ASR asset URL components"));
    }

    let redirect_policy = if parsed_base.scheme() == "https" {
        reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("too many ASR CDN redirects");
            }
            if is_public_https_target(attempt.url()) {
                attempt.follow()
            } else {
                attempt.error("disallowed non-public or non-HTTPS ASR redirect")
            }
        })
    } else {
        reqwest::redirect::Policy::none()
    };

    let client = reqwest::blocking::Client::builder()
        .redirect(redirect_policy)
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|_| VoiceAsrError::ModelDownloadFailed("HTTP client initialization failed"))?;
    let response = client
        .get(parsed_url)
        .send()
        .map_err(|_| VoiceAsrError::ModelDownloadFailed("ASR model HTTP download failed"))?;
    if !response.status().is_success() {
        return Err(VoiceAsrError::ModelDownloadFailed("ASR model server returned non-200 status"));
    }
    let cap =
        usize::try_from(asset.compressed_bytes).map_err(|_| VoiceAsrError::ModelIntegrityFailed)?;
    let mut out = Vec::with_capacity(cap.min(64 * 1024 * 1024));
    response
        .take(max_read)
        .read_to_end(&mut out)
        .map_err(|_| VoiceAsrError::ModelDownloadFailed("ASR model stream interrupted"))?;
    Ok(out)
}

fn verify_compressed_digest(compressed: &[u8], asset: &ModelAsset) -> Result<(), VoiceAsrError> {
    if u64::try_from(compressed.len()).ok() != Some(asset.compressed_bytes) {
        return Err(VoiceAsrError::ModelIntegrityFailed);
    }
    let expected_bytes = decode_sha256_hex(asset.gz_sha256_hex)?;
    let actual_digest = Sha256::digest(compressed);
    if !ct_eq_32(actual_digest.as_slice(), &expected_bytes) {
        return Err(VoiceAsrError::ModelIntegrityFailed);
    }
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let hi = HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0');
        let lo = HEX.get(usize::from(b & 0x0f)).copied().unwrap_or(b'0');
        out.push(char::from(hi));
        out.push(char::from(lo));
    }
    out
}

fn decode_sha256_hex(hex_str: &str) -> Result<[u8; 32], VoiceAsrError> {
    if hex_str.len() != 64 {
        return Err(VoiceAsrError::ModelIntegrityFailed);
    }
    let mut out = [0_u8; 32];
    let raw = hex_str.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(*raw.get(idx * 2).ok_or(VoiceAsrError::ModelIntegrityFailed)?)?;
        let lo = hex_nibble(*raw.get(idx * 2 + 1).ok_or(VoiceAsrError::ModelIntegrityFailed)?)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Result<u8, VoiceAsrError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(VoiceAsrError::ModelIntegrityFailed),
    }
}

fn ct_eq_32(left: &[u8], right: &[u8; 32]) -> bool {
    if left.len() != 32 {
        return false;
    }
    let mut diff = 0_u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn gunzip_bounded_to_temp(compressed: &[u8], tmp_path: &Path) -> Result<u64, VoiceAsrError> {
    let mut file = open_temp_file(tmp_path)?;
    let mut cursor = Cursor::new(compressed);
    let mut gz = GzDecoder::new(&mut cursor);
    let mut buf = vec![0_u8; 64 * 1024].into_boxed_slice();
    let mut written = 0_u64;
    loop {
        let n = gz.read(&mut buf).map_err(|_| VoiceAsrError::ModelIntegrityFailed)?;
        if n == 0 {
            break;
        }
        written = written.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if written > MAX_UNCOMPRESSED_MODEL_BYTES {
            return Err(VoiceAsrError::ModelIntegrityFailed);
        }
        let slice = buf.get(..n).ok_or(VoiceAsrError::ModelIntegrityFailed)?;
        file.write_all(slice)
            .map_err(|_| VoiceAsrError::CacheIo("failed writing gunzipped ASR model"))?;
    }
    if written == 0 || usize::try_from(cursor.position()).ok() != Some(compressed.len()) {
        return Err(VoiceAsrError::ModelIntegrityFailed);
    }
    file.sync_all().map_err(|_| VoiceAsrError::CacheIo("failed fsyncing gunzipped ASR model"))?;
    Ok(written)
}

fn open_temp_file(path: &Path) -> Result<File, VoiceAsrError> {
    crate::platform::fs::create_new_owner_only(path)
        .map_err(|_| VoiceAsrError::CacheIo("cannot create temp ASR model file"))
}

/// Loads `(vad_onnx_bytes, tinylid::Model)` using the bounded in-memory cache.
pub fn load_cached_lid_and_vad(
    data_root: &Path,
    bundle: &VerifiedBaseBundle,
) -> Result<Arc<(Vec<u8>, tinyasr::lid::Model)>, VoiceAsrError> {
    let dir = cache_dir(data_root);
    {
        let guard = loaded_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((cached_dir, entry)) = &guard.lid_and_vad
            && cached_dir == &dir
        {
            return Ok(Arc::clone(entry));
        }
    }
    let vad_bytes =
        fs::read(&bundle.vad).map_err(|_| VoiceAsrError::CacheIo("cannot read silero_vad"))?;
    let lid_bytes =
        fs::read(&bundle.lid).map_err(|_| VoiceAsrError::CacheIo("cannot read tinylid"))?;
    let mut lid = tinyasr::lid::Model::from_bytes(&lid_bytes)
        .map_err(|_| VoiceAsrError::ModelLoadFailed("tinylid model parse failed"))?;
    lid.set_vad(&vad_bytes)
        .map_err(|_| VoiceAsrError::ModelLoadFailed("silero_vad bind to tinylid failed"))?;
    lid.set_threads(RECOGNIZER_THREADS);
    let arc = Arc::new((vad_bytes, lid));
    {
        let mut guard = loaded_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.lid_and_vad = Some((dir, Arc::clone(&arc)));
    }
    Ok(arc)
}

/// Loads `Arc<tinyasr::Models>` (`.tzf` + `silero_vad.onnx` + `tinypar.tpar`) using a 2-pack LRU.
pub fn load_cached_recognizer(
    data_root: &Path,
    pack_id: &str,
    tzf_path: &Path,
    bundle: &VerifiedBaseBundle,
) -> Result<Arc<tinyasr::Models>, VoiceAsrError> {
    let dir = cache_dir(data_root);
    let key = (dir, pack_id.to_owned());
    {
        let mut guard = loaded_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pos) = guard.recognizers.iter().position(|(k, _)| k == &key)
            && let Some((k, found)) = guard.recognizers.remove(pos)
        {
            let cloned = Arc::clone(&found);
            guard.recognizers.push_back((k, found));
            return Ok(cloned);
        }
    }

    let mut models = tinyasr::Models::load_file(tzf_path, &bundle.vad)
        .map_err(|_| VoiceAsrError::ModelLoadFailed("tinyasr .tzf recognizer load failed"))?;
    models
        .set_para_file(Some(&bundle.par))
        .map_err(|_| VoiceAsrError::ModelLoadFailed("tinypar .tpar formatter load failed"))?;
    models.set_threads(RECOGNIZER_THREADS);
    let arc = Arc::new(models);
    {
        let mut guard = loaded_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pos) = guard.recognizers.iter().position(|(k, _)| k == &key) {
            guard.recognizers.remove(pos);
        }
        while guard.recognizers.len() >= MAX_LOADED_PACKS_IN_RAM {
            guard.recognizers.pop_front();
        }
        guard.recognizers.push_back((key, Arc::clone(&arc)));
    }
    Ok(arc)
}
