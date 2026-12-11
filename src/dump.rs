//! Bulk dump of the QuickTag scan results to flat TSV files.
//!
//! Companion to the GUI. Reuses the existing tag cache (never re-scans) and
//! produces grep/jq-friendly files intended for consumption by AI tools and
//! scripted analysis. See the MANIFEST.md this generator emits for the full
//! file set + example queries + semantic guide.

use std::{
    collections::BTreeMap,
    fs::{File, create_dir_all},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use quicktag_core::{classes::get_class_by_id, tagtypes::TagType};
use quicktag_scanner::TagCache;
use quicktag_strings::wordlist;
use rustc_hash::FxHashMap;
use tiger_pkg::{TagHash, Version, package_manager};

/// Replace characters that would break TSV parsing with safe escapes.
/// Tabs → literal `\t`, newlines → literal `\n`, CR → literal `\r`.
/// Lines are preserved on a single row; grep/awk/cut still work as expected.
fn tsv_safe(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\t' => "\\t".to_string(),
            '\n' => "\\n".to_string(),
            '\r' => "\\r".to_string(),
            _ => c.to_string(),
        })
        .collect()
}

/// Shared prefix emitted at the top of every .tsv so an AI reading any single
/// file is reminded what other files exist and what they contain. Maximises
/// chance that due-diligence reads cover the full dataset.
fn file_header_block(file_purpose: &str) -> String {
    format!(
        "# quicktag dump — {}\n\
         #\n\
         # This file is ONE of several produced by the same dump. If the datum you\n\
         # are looking for is not here, check these before concluding it does not\n\
         # exist:\n\
         #\n\
         #   MANIFEST.md             — Index, format conventions, example queries.\n\
         #                             READ FIRST for the full file set + \"looking\n\
         #                             for X → check file Y\" semantic guide.\n\
         #   tags.tsv                — Per-tag identity (type, class, package, size).\n\
         #   references.tsv          — Tag → tag reference edges (directed).\n\
         #   raw_strings.tsv         — Debug / dev strings embedded per tag.\n\
         #   wordlist_matches.tsv    — DECODED FNV hashes (compile-time names,\n\
         #                             e.g. sun_glow_shape, sky_lookup_generate).\n\
         #                             This is the gold data for identifying\n\
         #                             subsystems by name.\n\
         #   string_hashes.tsv       — FNV hashes WITHOUT wordlist decode\n\
         #                             (localization keys / unknown constants).\n\
         #   named_tags.tsv          — Bungie's internal named-tag catalog.\n\
         #   summary.json            — Row counts + dump metadata.\n\
         #\n\
         # Format:\n\
         #   - UTF-8, tab-separated, LF line endings.\n\
         #   - Lines beginning with `#` are comments; skip with `grep -v '^#'`.\n\
         #   - Column headers on the next non-comment line below.\n\
         #   - In value fields: embedded tab/newline/CR are escaped as \\t/\\n/\\r.\n\
         #\n",
        file_purpose
    )
}

pub fn run(out_dir: &Path) -> Result<()> {
    create_dir_all(out_dir).with_context(|| format!("create output dir {:?}", out_dir))?;

    // ---- Load the wordlist into a hash → names lookup ----
    // FNV collisions in the wordlist are possible; we accumulate all candidates
    // per hash so the dump is not silently lossy.
    log::info!("Building wordlist hash index…");
    let mut wordlist_index: FxHashMap<u32, Vec<String>> = FxHashMap::default();
    wordlist::load_wordlist(|s, h| {
        wordlist_index.entry(h).or_default().push(s.to_string());
    });
    log::info!("Wordlist index: {} unique hashes", wordlist_index.len());

    // ---- Load the scanner's tag cache (reuses the persistent on-disk cache
    // next to quicktag.exe — same one the GUI reads). We do not trigger a
    // re-scan; if the cache is missing or out of date, that's handled by
    // the caller running the normal scan first. Use the scanner's canonical
    // cache_path() which picks up the platform suffix (e.g. _ps4) — hand-
    // constructing with just version.id() misses that and tries the wrong
    // file.
    let pm = package_manager();
    let cache_path = quicktag_scanner::cache_path();
    log::info!("Loading tag cache from {}…", cache_path.display());
    let cache = match quicktag_scanner::cache::TagCache::load(&cache_path)? {
        quicktag_scanner::cache::CacheLoadResult::Loaded(c) => c,
        other => {
            anyhow::bail!(
                "Tag cache is not loadable ({:?}). Run `quicktag` once (without `dump`) to build the cache first.",
                std::mem::discriminant(&other)
            );
        }
    };
    log::info!("Tag cache loaded: {} entries", cache.hashes.len());

    // Pre-compute package-id → human package name once (iterating all package
    // paths is cheap; we do it here so the per-tag loop stays O(1) in lookups).
    let mut package_name_by_id: FxHashMap<u16, String> = FxHashMap::default();
    for (id, path) in pm.package_paths.iter() {
        package_name_by_id.insert(*id, format!("{}_{}", path.name, path.id));
    }

    // ---- Open all output files ----
    let out = |name: &str| -> Result<BufWriter<File>> {
        let p: PathBuf = out_dir.join(name);
        Ok(BufWriter::new(
            File::create(&p).with_context(|| format!("create {:?}", p))?,
        ))
    };

    let mut tags_f = out("tags.tsv")?;
    let mut refs_f = out("references.tsv")?;
    let mut raw_f = out("raw_strings.tsv")?;
    let mut wl_f = out("wordlist_matches.tsv")?;
    let mut sh_f = out("string_hashes.tsv")?;
    let mut nt_f = out("named_tags.tsv")?;

    // ---- Headers ----
    writeln!(
        tags_f,
        "{}tag_hash\ttag_type\tclass_name\tclass_id\tpackage_id\tpackage_name\tentry_index\tfile_size\tsecondary_class",
        file_header_block("tags.tsv — per-tag identity. Join key: tag_hash (col 1).")
    )?;
    writeln!(
        refs_f,
        "{}from_tag\tto_tag\tis_hash64",
        file_header_block(
            "references.tsv — tag reference graph (DIRECTED: from → to). is_hash64=1 marks 64-bit refs."
        )
    )?;
    writeln!(
        raw_f,
        "{}tag_hash\traw_string",
        file_header_block(
            "raw_strings.tsv — debug / dev strings (0x80800065 raw-string tags) grouped by containing tag."
        )
    )?;
    writeln!(
        wl_f,
        "{}tag_hash\thash_hex\tdecoded_name\tcolliding_names_count",
        file_header_block(
            "wordlist_matches.tsv — FNV1 compile-time hashes that the wordlist decoded back to a name. THIS IS THE GOLD for identifying subsystem names (e.g. sun_glow_shape, sky_lookup_generate). When a hash has multiple wordlist candidates we emit one row per candidate and record the total via colliding_names_count."
        )
    )?;
    writeln!(
        sh_f,
        "{}tag_hash\thash_hex",
        file_header_block(
            "string_hashes.tsv — localized-string / localization-key FNV hashes that had NO wordlist match. May represent localization keys or unknown constants. Cross-reference wordlist_matches.tsv first; if a hash isn't there, it will be here."
        )
    )?;
    writeln!(
        nt_f,
        "{}name\ttag_hash\tclass_name\tclass_id\tpackage_id\tpackage_name\tentry_index\tfile_size",
        file_header_block(
            "named_tags.tsv — Bungie's internal named-tag catalog. These are globally-addressable entry points (map tables, systems, etc.) that the engine references by name hash. Join via tag_hash to other files."
        )
    )?;

    // ---- Per-tag loop ----
    // BTreeMap ordering is stable and makes diffs across dumps readable.
    // TagHash is Copy, so dereference the &TagHash out of the iterator and
    // carry references to ScanResult (no clone).
    let ordered: BTreeMap<TagHash, &_> =
        cache.hashes.iter().map(|(k, v)| (*k, v)).collect();
    let mut tag_count = 0u64;
    let mut ref_count = 0u64;
    let mut raw_count = 0u64;
    let mut wl_count = 0u64;
    let mut sh_count = 0u64;

    for (tag_hash, scan) in ordered {
        tag_count += 1;

        let entry = pm.get_entry(tag_hash);
        // Borrow so `entry` stays available for the class_id_from_entry
        // lookup below (UEntryHeader isn't Copy).
        let (file_type, file_subtype, file_size) = match &entry {
            Some(e) => (e.file_type, e.file_subtype, e.file_size),
            None => (0, 0, 0),
        };
        let tag_type = TagType::from_type_subtype(file_type, file_subtype);
        // TagType implements Display but not Debug — use the Display formatter.
        let tag_type_str = format!("{tag_type}");

        // class_id / class_name: scanner stores `secondary_class` opportunistically;
        // for 8080-family tags the reference IS the class id. We prefer the
        // entry's reference when it's a plausible class hash, falling back to
        // scanner's secondary_class.
        let class_id_from_entry = entry.and_then(|e| {
            // Reference values on 8080-tags are typed class hashes; others
            // may be arbitrary. We just emit the raw ref and let the reader
            // join against other data for truth.
            Some(e.reference)
        });
        let class_id = scan.secondary_class.or(class_id_from_entry).unwrap_or(0);
        let class_name = get_class_by_id(class_id)
            .map(|c| c.name.clone())
            .unwrap_or_default();

        let pkg_id = tag_hash.pkg_id();
        let pkg_name = package_name_by_id
            .get(&pkg_id)
            .cloned()
            .unwrap_or_default();

        writeln!(
            tags_f,
            "{tag_hash}\t{tag_type_str}\t{class_name}\t{class_id:08X}\t{pkg_id:04X}\t{pkg_name}\t{entry_index}\t{file_size}\t{sec_class}",
            entry_index = tag_hash.entry_index(),
            sec_class = scan
                .secondary_class
                .map(|c| format!("{c:08X}"))
                .unwrap_or_default(),
        )?;

        // Outgoing references
        for item in &scan.file_hashes {
            writeln!(refs_f, "{}\t{}\t0", tag_hash, item.hash)?;
            ref_count += 1;
        }
        for item in &scan.file_hashes64 {
            // 64-bit refs still resolve to a TagHash via the package_manager
            // hash64_table; include the 64-bit form as the to_tag.
            writeln!(refs_f, "{}\t{:016X}\t1", tag_hash, item.hash.0)?;
            ref_count += 1;
        }

        // Raw strings
        for s in &scan.raw_strings {
            writeln!(raw_f, "{}\t{}", tag_hash, tsv_safe(s))?;
            raw_count += 1;
        }

        // Wordlist hashes — split into "decoded" vs "undecoded" based on
        // wordlist_index membership. ScannedItem has `.hash` (u32).
        for item in &scan.wordlist_hashes {
            let h = item.hash;
            match wordlist_index.get(&h) {
                Some(candidates) => {
                    let n = candidates.len();
                    for name in candidates {
                        writeln!(
                            wl_f,
                            "{}\t{:08X}\t{}\t{}",
                            tag_hash,
                            h,
                            tsv_safe(name),
                            n
                        )?;
                        wl_count += 1;
                    }
                }
                None => {
                    writeln!(sh_f, "{}\t{:08X}", tag_hash, h)?;
                    sh_count += 1;
                }
            }
        }
        // string_hashes field is the localization-hash family — emit as
        // undecoded since these are typically keys, not names.
        for item in &scan.string_hashes {
            let h = item.hash;
            if let Some(candidates) = wordlist_index.get(&h) {
                let n = candidates.len();
                for name in candidates {
                    writeln!(
                        wl_f,
                        "{}\t{:08X}\t{}\t{}",
                        tag_hash,
                        h,
                        tsv_safe(name),
                        n
                    )?;
                    wl_count += 1;
                }
            } else {
                writeln!(sh_f, "{}\t{:08X}", tag_hash, h)?;
                sh_count += 1;
            }
        }
    }

    // ---- Named tags ----
    let mut nt_count = 0u64;
    for nt in &pm.lookup.named_tags {
        let tag_hash = nt.hash;
        let entry = pm.get_entry(tag_hash);
        let (file_type, file_subtype, file_size, reference) = match entry {
            Some(e) => (e.file_type, e.file_subtype, e.file_size, e.reference),
            None => (0, 0, 0, 0),
        };
        let class_name = get_class_by_id(reference)
            .map(|c| c.name.clone())
            .unwrap_or_default();
        let _tag_type = TagType::from_type_subtype(file_type, file_subtype);
        let pkg_id = tag_hash.pkg_id();
        let pkg_name = package_name_by_id
            .get(&pkg_id)
            .cloned()
            .unwrap_or_default();
        writeln!(
            nt_f,
            "{}\t{}\t{}\t{:08X}\t{:04X}\t{}\t{}\t{}",
            tsv_safe(&nt.name),
            tag_hash,
            class_name,
            reference,
            pkg_id,
            pkg_name,
            tag_hash.entry_index(),
            file_size,
        )?;
        nt_count += 1;
    }

    // ---- Close all files + summary ----
    tags_f.flush()?;
    refs_f.flush()?;
    raw_f.flush()?;
    wl_f.flush()?;
    sh_f.flush()?;
    nt_f.flush()?;

    // MANIFEST + summary
    write_manifest(out_dir, &pm.version, tag_count, ref_count, raw_count, wl_count, sh_count, nt_count)?;

    log::info!("Dump complete — written to {:?}", out_dir);
    log::info!(
        "Counts: tags={} refs={} raw={} wl={} sh={} named={}",
        tag_count,
        ref_count,
        raw_count,
        wl_count,
        sh_count,
        nt_count
    );
    Ok(())
}

fn write_manifest(
    out_dir: &Path,
    version: &tiger_pkg::GameVersion,
    tags: u64,
    refs: u64,
    raw: u64,
    wl: u64,
    sh: u64,
    named: u64,
) -> Result<()> {
    let manifest = format!(
        "# QuickTag dump — MANIFEST\n\
         \n\
         Generated by the `quicktag dump` subcommand (Susurrous-GIT/quicktag fork).\n\
         \n\
         - Game version: `{version:?}`\n\
         - Source cache: `tags_{id}.cache` (next to the `quicktag.exe` that ran this dump)\n\
         \n\
         ## Read first if you are an AI agent\n\
         \n\
         This directory contains **multiple TSV files** plus this MANIFEST. The data is\n\
         intentionally split by semantic category so you can grep fast. Do NOT conclude\n\
         something is absent after checking only one file — the \"semantic to file\"\n\
         guide below tells you where each kind of information lives.\n\
         \n\
         Every TSV starts with a `#`-commented header block that repeats the file list\n\
         so even partial context (reading only one file) still shows you the rest.\n\
         \n\
         ## Files\n\
         \n\
         | File | Rows | What it contains | Join key |\n\
         |---|---:|---|---|\n\
         | `tags.tsv` | {tags} | Per-tag identity: hash, type, class, package, size | `tag_hash` (col 1) |\n\
         | `references.tsv` | {refs} | Tag → tag edges (directed). is_hash64=1 marks 64-bit refs | `from_tag`, `to_tag` |\n\
         | `raw_strings.tsv` | {raw} | Debug / dev strings embedded in tags | `tag_hash` |\n\
         | `wordlist_matches.tsv` | {wl} | **Decoded FNV hashes → names.** The gold data for subsystem identification | `tag_hash`, `hash_hex` |\n\
         | `string_hashes.tsv` | {sh} | FNV hashes with NO wordlist match (localization keys / unknown constants) | `tag_hash`, `hash_hex` |\n\
         | `named_tags.tsv` | {named} | Bungie's internal named-tag catalog | `tag_hash` |\n\
         | `summary.json` | — | Machine-readable counts + version metadata | — |\n\
         \n\
         ## Looking for X → check file Y\n\
         \n\
         - **A function / system / constant name** (e.g. `sun_glow_shape`, `sky_lookup_generate`, `grognok`)\n\
           → `wordlist_matches.tsv` first (decoded names). If you don't find it there, also check\n\
             `raw_strings.tsv` (names sometimes leak as literal debug strings).\n\
         - **A debug / dev breadcrumb string** (`\"atmosphere_phase\"`, `\"skybox_runtime\"`)\n\
           → `raw_strings.tsv`.\n\
         - **Which tags reference tag X?**\n\
           → `grep $'\\t'X$'\\t'` in column 2 of `references.tsv`.\n\
         - **What does tag X reference?**\n\
           → `grep ^X$'\\t'` in column 1 of `references.tsv`.\n\
         - **What type / class / package is tag X?**\n\
           → `grep ^X$'\\t'` in `tags.tsv`.\n\
         - **The name Bungie gave a globally-addressable tag**\n\
           → `named_tags.tsv`.\n\
         - **An opaque FNV hash you want to translate**\n\
           → `wordlist_matches.tsv` by `hash_hex`. If absent, it's in `string_hashes.tsv`\n\
             (meaning the embedded wordlist does not know the name).\n\
         \n\
         ## Format conventions\n\
         \n\
         - UTF-8, tab-separated, LF line endings.\n\
         - Comments start with `#` — strip with `grep -v '^{slash}#'`.\n\
         - Column header line is the first non-comment line.\n\
         - In value fields, embedded tab/newline/CR are escaped as `\\t`, `\\n`, `\\r`.\n\
         - Hashes: `tag_hash` is formatted using tiger-pkg's TagHash Display (typically\n\
           8 hex digits, uppercase). FNV string hashes (`hash_hex` columns) are 8 hex\n\
           digits, uppercase, no `0x` prefix.\n\
         \n\
         ## Example queries\n\
         \n\
         ```bash\n\
         # Every tag whose decoded names contain \"sky\" (case-insensitive)\n\
         grep -v '^#' wordlist_matches.tsv | awk -F'\\t' 'tolower($3) ~ /sky/ {{print $1}}' | sort -u\n\
         \n\
         # The decoded name for a specific hash (e.g. 0xABCDEF01)\n\
         grep -v '^#' wordlist_matches.tsv | awk -F'\\t' '$2 == \"ABCDEF01\" {{print $3}}' | sort -u\n\
         \n\
         # Every tag referencing tag 0x80AF2000\n\
         grep -v '^#' references.tsv | awk -F'\\t' '$2 == \"80AF2000\" {{print $1}}'\n\
         \n\
         # Every raw string containing \"atmosphere\"\n\
         grep -v '^#' raw_strings.tsv | grep -i atmosphere\n\
         \n\
         # Join: tags with a \"sky_\" decoded name AND at least one raw string\n\
         comm -12 \\\n\
             <(grep -v '^#' wordlist_matches.tsv | awk -F'\\t' 'tolower($3) ~ /^sky_/ {{print $1}}' | sort -u) \\\n\
             <(grep -v '^#' raw_strings.tsv       | cut -f1 | sort -u)\n\
         ```\n\
         \n\
         ## Not yet in this dump (phase 2 candidates)\n\
         \n\
         The following are visible in the QuickTag GUI but are not yet emitted. If you need them,\n\
         they can be added to the dumper later — do NOT infer their absence from the data as a\n\
         statement that the information does not exist.\n\
         \n\
         - `textures.tsv` — texture tag catalog (dimensions, format, mip chain)\n\
         - `audio_events.tsv` — Wwise event catalog\n\
         - `audio_streams.tsv` — Wwise stream catalog (per-package, with durations)\n\
         - `packages.tsv` — one row per package (name, id, path, entry count)\n\
         - `classes.tsv` — tag class id → class name master lookup\n\
         ",
        version = version,
        id = version.id(),
        tags = tags,
        refs = refs,
        raw = raw,
        wl = wl,
        sh = sh,
        named = named,
        slash = "",
    );
    std::fs::write(out_dir.join("MANIFEST.md"), manifest)?;

    let summary = serde_json::json!({
        "version": format!("{:?}", version),
        "version_id": version.id(),
        "counts": {
            "tags": tags,
            "references": refs,
            "raw_strings": raw,
            "wordlist_matches": wl,
            "string_hashes_unmatched": sh,
            "named_tags": named,
        },
        "files": [
            "MANIFEST.md",
            "tags.tsv",
            "references.tsv",
            "raw_strings.tsv",
            "wordlist_matches.tsv",
            "string_hashes.tsv",
            "named_tags.tsv",
            "summary.json",
        ],
    });
    std::fs::write(
        out_dir.join("summary.json"),
        serde_json::to_string_pretty(&summary)?,
    )?;

    Ok(())
}
