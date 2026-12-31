// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Pinned SHA-256 and byte-length registry for `TelegramMessenger/TinyASR`
//! (`0b8ad96c026b90e3d47e20fa2b3d7b0c87a68239`) base assets and all 38 INT4 language packs.

use std::collections::BTreeSet;

/// Default HTTPS base URL for on-demand `TinyASR` `.gz` model assets.
pub(crate) const DEFAULT_MODEL_BASE_URL: &str = "https://huggingface.co/TelegramMessenger/TinyASR/resolve/0b8ad96c026b90e3d47e20fa2b3d7b0c87a68239/models";

/// Environment variable allowing deterministic local test mirror overrides (still subject to
/// identical hardcoded compressed byte-size and SHA-256 verification).
pub(crate) const MODEL_BASE_URL_ENV: &str = "RAMFLUX_TINYASR_BASE_URL";

/// One pinned `.gz` model asset and its uncompressed target filename.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ModelAsset {
    pub gz_file: &'static str,
    pub target_file: &'static str,
    pub compressed_bytes: u64,
    pub gz_sha256_hex: &'static str,
}

/// One pinned `.tzf.gz` language recognizer pack and the ISO/BCP-47 codes it covers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LanguagePackAsset {
    pub pack_id: &'static str,
    pub asset: ModelAsset,
    pub languages: &'static [&'static str],
}

pub(crate) const SILERO_VAD_ASSET: ModelAsset = ModelAsset {
    gz_file: "silero_vad.onnx.gz",
    target_file: "silero_vad.onnx",
    compressed_bytes: 1_936_861,
    gz_sha256_hex: "4f4fd094f7d05a852d037c5c190c91fd2c0b87047f4f788da63ad7322e7fbc13",
};

pub(crate) const TINYLID_ASSET: ModelAsset = ModelAsset {
    gz_file: "tinylid.bin.gz",
    target_file: "tinylid.bin",
    compressed_bytes: 3_877_996,
    gz_sha256_hex: "40237963d6012b31ac8a62a3efe887f0a1a1a07ed6dd99bf0b3e48b739029876",
};

pub(crate) const TINYPAR_ASSET: ModelAsset = ModelAsset {
    gz_file: "tinypar.tpar.gz",
    target_file: "tinypar.tpar",
    compressed_bytes: 714_826,
    gz_sha256_hex: "cc84c450dd4e4fd84932e09f1e4154cced22ce2026a2e949d26ceeca072a4d50",
};

pub(crate) const BASE_BUNDLE_ASSETS: [ModelAsset; 3] =
    [SILERO_VAD_ASSET, TINYLID_ASSET, TINYPAR_ASSET];

macro_rules! pack {
    ($id:literal, $gz:literal, $target:literal, $bytes:literal, $sha:literal, [$($lang:literal),+ $(,)?]) => {
        LanguagePackAsset {
            pack_id: $id,
            asset: ModelAsset {
                gz_file: $gz,
                target_file: $target,
                compressed_bytes: $bytes,
                gz_sha256_hex: $sha,
            },
            languages: &[$($lang),+],
        }
    };
}

/// All 38 official `.tzf.gz` INT4 Zipformer/Zapformer packs in revision `0b8ad96c026b`.
pub(crate) const LANGUAGE_PACKS: [LanguagePackAsset; 38] = [
    pack!(
        "am",
        "am.tzf.gz",
        "am.tzf",
        36_730_123,
        "51a75b6df8bdc1b1d220015c5a9849499dfe63b8e1c59b7e9d4fa5777f6bb827",
        ["am"]
    ),
    pack!(
        "ar",
        "ar.tzf.gz",
        "ar.tzf",
        31_288_180,
        "ab77dcb6a17fd2b4b0d0ecf1534f6b1147ab28dbabcd6e5a4c4340bdd5eeb4e3",
        ["ar"]
    ),
    pack!(
        "be",
        "be.tzf.gz",
        "be.tzf",
        36_771_925,
        "550c75a2e67f7d9a8f9a294a30d174ea3d4e6823035ce7905581f034c406f744",
        ["be"]
    ),
    pack!(
        "bg-sr-hr-bs-sl-mk",
        "bg-sr-hr-bs-sl-mk.tzf.gz",
        "bg-sr-hr-bs-sl-mk.tzf",
        36_792_910,
        "5a0818f88129b4ca15a6e5684901329a056661d9b8b8025d69ac8bb242d9d189",
        ["bg", "sr", "hr", "bs", "sl", "mk"]
    ),
    pack!(
        "bn",
        "bn.tzf.gz",
        "bn.tzf",
        35_834_382,
        "acf676cdf33b97072f83224a5af7af105f1a4d86d7e448b6a4afc5d387cba791",
        ["bn"]
    ),
    pack!(
        "el",
        "el.tzf.gz",
        "el.tzf",
        35_845_004,
        "d3f8672c1908d2bcc34c92ee33b32ea89deea0c0e94559b923d5b4a7f3cc2361",
        ["el"]
    ),
    pack!(
        "en-es-it-pt",
        "en-es-it-pt.tzf.gz",
        "en-es-it-pt.tzf",
        32_201_841,
        "7f2dcfcf16abd076769291aff538afa48ae08697c1ec69b90c7b9896f28b2e20",
        ["en", "es", "it", "pt"]
    ),
    pack!(
        "en-fa",
        "en-fa.tzf.gz",
        "en-fa.tzf",
        30_111_631,
        "026ec5da9f9eede7619f2c18e1fe2766a389dd6368f998572d2edc7cb9e36411",
        ["en", "fa"]
    ),
    pack!(
        "en-km",
        "en-km.tzf.gz",
        "en-km.tzf",
        30_127_841,
        "3c967ecf85208ef859f8610084df306b844f01a82f072aeda1413f960774d590",
        ["en", "km"]
    ),
    pack!(
        "en-ru-uk",
        "en-ru-uk.tzf.gz",
        "en-ru-uk.tzf",
        33_400_935,
        "5215d4e6c90b9c119f1267862d83833ba5b6ea9c28c5df4ebefe4265e26f2f53",
        ["en", "ru", "uk"]
    ),
    pack!(
        "fa",
        "fa.tzf.gz",
        "fa.tzf",
        35_815_690,
        "88dce8f9af55e337f325834222808017fe5764a35e5a8ac52375b4779808e71f",
        ["fa"]
    ),
    pack!(
        "fr-de",
        "fr-de.tzf.gz",
        "fr-de.tzf",
        32_274_593,
        "bad824503ae2250abab9004e36e863746e540209e01200a2294314e185a6b226",
        ["fr", "de"]
    ),
    pack!(
        "gu-bn-pa-si-or-as",
        "gu-bn-pa-si-or-as.tzf.gz",
        "gu-bn-pa-si-or-as.tzf",
        38_290_793,
        "5199fb8981ed019731d7baa1b078043607814b9c10ee76f0ef741a4583d9c83d",
        ["gu", "bn", "pa", "si", "or", "as"]
    ),
    pack!(
        "he",
        "he.tzf.gz",
        "he.tzf",
        37_799_563,
        "dcda824d137c690816796803af6dfccaab82beb3a1d9387e446803b12aa2d365",
        ["he"]
    ),
    pack!(
        "hi-mr-ur",
        "hi-mr-ur.tzf.gz",
        "hi-mr-ur.tzf",
        31_845_582,
        "e3e961db0dfb0fc7508b70015280a1e7aae97d5a458840ca08b7d475e59a94ed",
        ["hi", "mr", "ur"]
    ),
    pack!(
        "hu-fi-et",
        "hu-fi-et.tzf.gz",
        "hu-fi-et.tzf",
        37_774_766,
        "1a9748a89206e1dd0d34111d36e9c26e6ce81118da9258287601adcaaebca353",
        ["hu", "fi", "et"]
    ),
    pack!(
        "id-ms",
        "id-ms.tzf.gz",
        "id-ms.tzf",
        31_307_736,
        "5f4dc3a9a59b4ffbac3dfcef3cbd487c1859cb3967f38c1400e7a85230ae7eac",
        ["id", "ms"]
    ),
    pack!(
        "ja",
        "ja.tzf.gz",
        "ja.tzf",
        38_764_152,
        "a45ae9ceefd835f445129186d305162ee40a2c7603b2c8bd762e4a51cbb303d7",
        ["ja"]
    ),
    pack!(
        "ka-hy",
        "ka-hy.tzf.gz",
        "ka-hy.tzf",
        36_813_389,
        "28977ea8f4dae34968e1bc8f717dc8c34773fdbad97e5991c4fa369e22e5d73b",
        ["ka", "hy"]
    ),
    pack!(
        "kk-ky",
        "kk-ky.tzf.gz",
        "kk-ky.tzf",
        37_766_858,
        "9af0bc3bb49824d7c5e02a9f81118b19d5d8984af75479a8ab18e8e0ccc7bd12",
        ["kk", "ky"]
    ),
    pack!(
        "ko",
        "ko.tzf.gz",
        "ko.tzf",
        37_771_646,
        "90628502ceb88b0d06f7d47a0d01f2a2c5be7ff5df940050c8a58837396a24f0",
        ["ko"]
    ),
    pack!(
        "ku",
        "ku.tzf.gz",
        "ku.tzf",
        36_787_158,
        "142e1985f19571e75761fecd7d40d27d67f6c21090e4245cdebbb28205b08ae8",
        ["ku"]
    ),
    pack!(
        "lt-lv",
        "lt-lv.tzf.gz",
        "lt-lv.tzf",
        36_807_639,
        "908d833e27a77289c20ff114b9567e45836d33eb7b79af037df649906b7d6991",
        ["lt", "lv"]
    ),
    pack!(
        "mn",
        "mn.tzf.gz",
        "mn.tzf",
        36_715_471,
        "4ad0c074a4996f2e7de27a96504b5967fb53dc218b1c701c7c7b34d87f50f295",
        ["mn"]
    ),
    pack!(
        "my",
        "my.tzf.gz",
        "my.tzf",
        35_838_550,
        "d0deec7b8c745e5f66424c3b98e745d300b0c5f881372a040216dfcbdffda7ce",
        ["my"]
    ),
    pack!(
        "nl-sv-no-da-is-af",
        "nl-sv-no-da-is-af.tzf.gz",
        "nl-sv-no-da-is-af.tzf",
        38_278_216,
        "f3953e13b986071c11fc333ae6d9ca973fc0a67e9364fb5203e4ac7082e8d234",
        ["nl", "sv", "no", "nb", "nn", "da", "is", "af"]
    ),
    pack!(
        "pl-cs-sk",
        "pl-cs-sk.tzf.gz",
        "pl-cs-sk.tzf",
        31_813_763,
        "66ecf9a7b787e9dc77e8b1eb56357e38f309101ea8c531825b34961f8da891fd",
        ["pl", "cs", "sk"]
    ),
    pack!(
        "ro-sq",
        "ro-sq.tzf.gz",
        "ro-sq.tzf",
        36_809_390,
        "3ded1e7a2330cf38ebabbf1521d90f91ab6f3c32fbf01be009910fc190546d91",
        ["ro", "sq"]
    ),
    pack!(
        "ta-te-kn-ml",
        "ta-te-kn-ml.tzf.gz",
        "ta-te-kn-ml.tzf",
        38_749_394,
        "650a602c38c3472f0edc7aed79419fa059dc1b8887dc2e49e2333503add04853",
        ["ta", "te", "kn", "ml"]
    ),
    pack!(
        "tg",
        "tg.tzf.gz",
        "tg.tzf",
        36_742_394,
        "362f72d70df36b7c7dfeb78b440165d2c3035468dcb39eed0997aa371ebe2f69",
        ["tg"]
    ),
    pack!(
        "th-lo",
        "th-lo.tzf.gz",
        "th-lo.tzf",
        36_804_870,
        "0293cfe94a3a344c308365e348570427d6436f7bcc737da961d69eedc4c2b7d8",
        ["th", "lo"]
    ),
    pack!(
        "tk",
        "tk.tzf.gz",
        "tk.tzf",
        36_778_359,
        "17c8a03f92f6a80f3d20536fea81b685b8fe801f7b2226c767cf0f27fb27c967",
        ["tk"]
    ),
    pack!(
        "tr-az",
        "tr-az.tzf.gz",
        "tr-az.tzf",
        31_313_496,
        "8c24de3262e4615cb0734a32be7ebf9e48eaddf60d9a9bfd4f95d16bb0691a78",
        ["tr", "az"]
    ),
    pack!(
        "tt-ba",
        "tt-ba.tzf.gz",
        "tt-ba.tzf",
        37_754_681,
        "3417ec872ce7cd9fff0935534a01d788d05b66d5c3e1b6c84f2b46d020442052",
        ["tt", "ba"]
    ),
    pack!(
        "uz",
        "uz.tzf.gz",
        "uz.tzf",
        34_192_838,
        "28593eb4d94907077162a508c3953913e25ee1ae7e1c49888812e86e4a955546",
        ["uz"]
    ),
    pack!(
        "vi",
        "vi.tzf.gz",
        "vi.tzf",
        36_794_068,
        "57435cb0ccc03aabd571b15fe550dcb5474f7abc75d4e7f541aaa7d5cf6d25fe",
        ["vi"]
    ),
    pack!(
        "yue",
        "yue.tzf.gz",
        "yue.tzf",
        39_728_127,
        "8e7cce5aed5c546930259bb7f0eb5073b72194c2a403775b5b30e00c32fec29e",
        ["yue"]
    ),
    pack!(
        "zh",
        "zh.tzf.gz",
        "zh.tzf",
        37_248_428,
        "533cd1ccf30fc6f4e0308dfa81f80f0323bacc51a927c1850a24e7a8e176bb59",
        ["zh", "zh-CN", "zh-TW", "zh-Hans", "zh-Hant"]
    ),
];

/// Primary ISO-639 codes passed to `tinylid::Model::detect` across all 38 shipped packs.
pub(crate) const ALL_LID_CANDIDATE_CODES: &[&str] = &[
    "af", "am", "ar", "as", "az", "ba", "be", "bg", "bn", "bs", "cs", "da", "de", "el", "en", "es",
    "et", "fa", "fi", "fr", "gu", "he", "hi", "hr", "hu", "hy", "id", "is", "it", "ja", "ka", "kk",
    "km", "kn", "ko", "ku", "ky", "lo", "lt", "lv", "mk", "ml", "mn", "mr", "ms", "my", "nl", "no",
    "or", "pa", "pl", "pt", "ro", "ru", "si", "sk", "sl", "sq", "sr", "sv", "ta", "te", "tg", "th",
    "tk", "tr", "tt", "uk", "ur", "uz", "vi", "yue", "zh",
];

/// Looks up a language pack by its exact `pack_id` (e.g. `"zh"`, `"en-ru-uk"`).
#[must_use]
pub fn pack_by_id(pack_id: &str) -> Option<&'static LanguagePackAsset> {
    LANGUAGE_PACKS.iter().find(|pack| pack.pack_id == pack_id)
}

/// Normalizes a BCP-47 / ISO language tag into a canonical primary/variant tag used by our 38 packs.
#[must_use]
pub fn normalize_language_code(raw: &str) -> Option<String> {
    let cleaned = raw.trim().replace('_', "-");
    if cleaned.is_empty() || cleaned.len() > 64 {
        return None;
    }
    let lower = cleaned.to_ascii_lowercase();
    if matches!(lower.as_str(), "yue" | "zh-hk" | "zh-mo" | "zh-yue") {
        return Some("yue".to_owned());
    }
    let primary = lower.split('-').next().unwrap_or(lower.as_str());
    match primary {
        "cmn" | "zh" => Some("zh".to_owned()),
        "iw" => Some("he".to_owned()),
        "in" => Some("id".to_owned()),
        "ji" => None,
        "nb" => Some("nb".to_owned()),
        "nn" => Some("nn".to_owned()),
        other if !other.is_empty() => Some(other.to_owned()),
        _ => None,
    }
}

/// Resolves a normalized or raw language tag to its canonical `.tzf.gz` pack, reusing an
/// already-cached multilingual pack (`en-*`, `fa`/`en-fa`, `bn`/`gu-bn-pa-si-or-as`) if installed.
#[must_use]
pub fn resolve_pack_for_language(
    raw_lang: &str,
    cached_packs: &BTreeSet<String>,
) -> Option<(&'static LanguagePackAsset, String)> {
    let norm = normalize_language_code(raw_lang)?;
    match norm.as_str() {
        "en" => {
            for candidate in ["en-ru-uk", "en-es-it-pt", "en-fa", "en-km"] {
                if cached_packs.contains(candidate)
                    && let Some(pack) = pack_by_id(candidate)
                {
                    return Some((pack, "en".to_owned()));
                }
            }
            return pack_by_id("en-ru-uk").map(|pack| (pack, "en".to_owned()));
        }
        "fa" => {
            for candidate in ["fa", "en-fa"] {
                if cached_packs.contains(candidate)
                    && let Some(pack) = pack_by_id(candidate)
                {
                    return Some((pack, "fa".to_owned()));
                }
            }
            return pack_by_id("fa").map(|pack| (pack, "fa".to_owned()));
        }
        "bn" => {
            for candidate in ["bn", "gu-bn-pa-si-or-as"] {
                if cached_packs.contains(candidate)
                    && let Some(pack) = pack_by_id(candidate)
                {
                    return Some((pack, "bn".to_owned()));
                }
            }
            return pack_by_id("bn").map(|pack| (pack, "bn".to_owned()));
        }
        "nb" | "nn" | "no" => {
            return pack_by_id("nl-sv-no-da-is-af").map(|pack| (pack, norm));
        }
        _ => {}
    }

    for pack in &LANGUAGE_PACKS {
        if pack
            .languages
            .iter()
            .any(|code| code.eq_ignore_ascii_case(&norm) || primary_subtag_eq(code, &norm))
        {
            return Some((pack, norm));
        }
    }
    None
}

/// Selects the exact code accepted by `tinyasr::Models::langs()` for a resolved language tag.
#[must_use]
pub fn select_model_language_code(model_langs: &[&str], requested: &str) -> Option<String> {
    let req = requested.trim();
    if let Some(exact) = model_langs.iter().find(|code| code.eq_ignore_ascii_case(req)) {
        return Some((*exact).to_owned());
    }
    if req.eq_ignore_ascii_case("nb")
        && let Some(bokmal) = model_langs.iter().find(|code| {
            code.to_ascii_lowercase().starts_with("no-bokm") || code.eq_ignore_ascii_case("nb")
        })
    {
        return Some((*bokmal).to_owned());
    }
    if req.eq_ignore_ascii_case("nn")
        && let Some(nynorsk) = model_langs.iter().find(|code| {
            code.to_ascii_lowercase().starts_with("no-nynorsk") || code.eq_ignore_ascii_case("nn")
        })
    {
        return Some((*nynorsk).to_owned());
    }
    let primary = if matches!(req.to_ascii_lowercase().as_str(), "nb" | "nn") {
        "no"
    } else {
        req.split(['-', '_']).next().unwrap_or(req)
    };
    if let Some(found) = model_langs.iter().find(|code| {
        code.eq_ignore_ascii_case(primary)
            || code.split(['-', '_']).next().is_some_and(|base| base.eq_ignore_ascii_case(primary))
    }) {
        return Some((*found).to_owned());
    }
    model_langs.first().map(|first| (*first).to_owned())
}

fn primary_subtag_eq(a: &str, b: &str) -> bool {
    let ap = a.split(['-', '_']).next().unwrap_or(a);
    let bp = b.split(['-', '_']).next().unwrap_or(b);
    ap.eq_ignore_ascii_case(bp)
}
