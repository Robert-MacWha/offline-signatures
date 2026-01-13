use parquet::file::reader::{FileReader, SerializedFileReader};
use parquet::record::Field;
use rayon::prelude::*;
use std::collections::HashMap;
use std::error::Error;
use std::fs::File;
use std::path::Path;

use offline_signatures::signature::Signature;

const SIGNATURES_URL: &str = "https://export.sourcify.dev/";
const SIGNATURES_DIR: &str = "signatures/";
const USAGE_DIR: &str = "usage/";
const MIN_USAGE_COUNT: u32 = 50;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(SIGNATURES_DIR)?;
    std::fs::create_dir_all(USAGE_DIR)?;

    // Step 1: Load all signatures
    println!("Building signature database...");
    let sig_files = get_files("v2/signatures/")?;
    println!("Found {} signature files", sig_files.len());

    // Download all files in parallel
    sig_files.par_iter().enumerate().for_each(|(idx, url)| {
        let local_file = format!("{}file_{}.parquet", SIGNATURES_DIR, idx);
        download_file(url, &local_file).unwrap();
    });

    // Process files in parallel
    let start = std::time::Instant::now();
    let local_lookups: Vec<HashMap<[u8; 32], String>> = sig_files
        .par_iter()
        .enumerate()
        .map(|(idx, _url)| {
            let local_file = format!("{}file_{}.parquet", SIGNATURES_DIR, idx);
            println!(
                "Processing signature file {}/{}...",
                idx + 1,
                sig_files.len()
            );

            let file = File::open(&local_file).unwrap();
            let reader = SerializedFileReader::new(file).unwrap();
            extract_signature_names(reader).unwrap()
        })
        .collect();
    let duration = start.elapsed();
    println!("Processed signature files in: {:?}", duration);

    // Merge all local maps
    let mut sig_lookup: HashMap<[u8; 32], String> = HashMap::new();
    for local_map in local_lookups {
        for (hash, text) in local_map {
            sig_lookup.entry(hash).or_insert(text);
        }
    }

    println!("Found {} unique signatures", sig_lookup.len());

    // Step 2: Count usage from compiled_contracts_signatures
    println!("Counting signature usage in contracts...");
    let usage_files = get_files("v2/compiled_contracts_signatures/")?;
    println!("Found {} usage files", usage_files.len());

    // Download all files in parallel
    usage_files.par_iter().enumerate().for_each(|(idx, url)| {
        let local_file = format!("{}file_{}.parquet", USAGE_DIR, idx);
        download_file(url, &local_file).unwrap();
    });

    // Process files in parallel
    let local_counts: Vec<HashMap<[u8; 32], u32>> = usage_files
        .par_iter()
        .enumerate()
        .map(|(idx, _url)| {
            let local_file = format!("{}file_{}.parquet", USAGE_DIR, idx);
            println!("Processing usage file {}/{}", idx + 1, usage_files.len());

            let file = File::open(&local_file).unwrap();
            let reader = SerializedFileReader::new(file).unwrap();
            count_signature_usage(reader).unwrap()
        })
        .collect();

    // Merge all local counts
    let mut usage_counts: HashMap<[u8; 32], u32> = HashMap::new();
    for local_count in local_counts {
        for (hash, count) in local_count {
            *usage_counts.entry(hash).or_insert(0) += count;
        }
    }

    // Step 3: Combine and sort
    println!("Building final dataset...");

    let mut signatures: Vec<Signature> = sig_lookup
        .into_iter()
        .map(|(hash_32, text)| {
            let count = usage_counts.get(&hash_32).copied().unwrap_or(0);
            let selector: [u8; 4] = hash_32[..4].try_into().unwrap();
            Signature {
                selector,
                hash_32,
                text,
                count,
            }
        })
        .collect();

    // Prune to only those with > MIN_USAGE_COUNT counts
    signatures.sort_by(|a, b| b.count.cmp(&a.count));
    signatures.retain(|sig| sig.count >= MIN_USAGE_COUNT);

    println!("Pruned to {} signatures", signatures.len());

    // Step 4: Group by 4-byte selector
    println!("Grouping by selector...");
    let mut grouped: HashMap<[u8; 4], Vec<Signature>> = HashMap::new();
    for sig in signatures {
        grouped
            .entry(sig.selector)
            .or_insert_with(Vec::new)
            .push(sig);
    }

    println!("Grouped into {} unique selectors", grouped.len());

    println!("Serializing with rkyv...");
    let serialized = rkyv::to_bytes::<rkyv::rancor::Error>(&grouped)?;

    println!("Compressing...");
    let compressed = zstd::encode_all(&serialized[..], 19)?;

    std::fs::write("signatures.rkyv.zst", &compressed)?;

    println!(
        "Wrote signatures.rkyv.zst ({:.1} MB)",
        compressed.len() as f64 / 1_000_000.0
    );

    // Print top and bottom signatures by selector
    let mut all_sigs: Vec<&Signature> = grouped.values().flat_map(|v| v.iter()).collect();
    all_sigs.sort_by(|a, b| b.count.cmp(&a.count));

    println!("\nTop 10 most common signatures:");
    for (i, sig) in all_sigs.iter().take(10).enumerate() {
        println!("{}. {} (count: {})", i + 1, sig.text, sig.count);
    }

    println!("\nBottom 10 least common signatures:");
    for (i, sig) in all_sigs.iter().rev().take(10).enumerate() {
        println!("{}. {} (count: {})", i + 1, sig.text, sig.count);
    }

    Ok(())
}

fn extract_signature_names(
    reader: SerializedFileReader<File>,
) -> Result<HashMap<[u8; 32], String>, Box<dyn Error + 'static>> {
    let mut local_map = HashMap::new();

    for record in reader.get_row_iter(None)? {
        let record = match record {
            Ok(r) => r,
            Err(_) => continue,
        };

        let mut text_opt = None;
        let mut bytes_opt = None;

        for (name, field) in record.get_column_iter() {
            match name.as_str() {
                "signature" => {
                    if let Field::Str(s) = field {
                        text_opt = Some(s.clone());
                    }
                }
                "signature_hash_32" => {
                    if let Field::Bytes(b) = field {
                        bytes_opt = Some(b.data().to_vec());
                    }
                }
                _ => {}
            }
        }

        if let (Some(text), Some(bytes)) = (text_opt, bytes_opt) {
            if bytes.len() == 32 {
                let hash: [u8; 32] = bytes.try_into().unwrap();
                local_map.entry(hash).or_insert(text);
            }
        }
    }

    Ok(local_map)
}

fn count_signature_usage(
    reader: SerializedFileReader<File>,
) -> Result<HashMap<[u8; 32], u32>, Box<dyn Error + 'static>> {
    let schema = reader.metadata().file_metadata().schema_descr();
    let mut hash_idx = None;
    let mut type_idx = None;

    for (i, col) in schema.columns().iter().enumerate() {
        match col.name() {
            "signature_hash_32" => hash_idx = Some(i),
            "signature_type" => type_idx = Some(i),
            _ => {}
        }
    }

    let (Some(hash_idx), Some(type_idx)) = (hash_idx, type_idx) else {
        return Ok(HashMap::new());
    };

    let mut local_counts = HashMap::new();

    for record in reader.get_row_iter(None)? {
        let record = match record {
            Ok(r) => r,
            Err(_) => continue,
        };

        let fields: Vec<_> = record.get_column_iter().collect();

        if let Some((_, Field::Str(sig_type))) = fields.get(type_idx) {
            if sig_type != "function" {
                continue;
            }
        }

        if let Some((_, Field::Bytes(b))) = fields.get(hash_idx) {
            let bytes = b.data();
            if bytes.len() == 32 {
                let hash: [u8; 32] = bytes.try_into().unwrap();
                *local_counts.entry(hash).or_insert(0) += 1;
            }
        }
    }

    Ok(local_counts)
}

fn get_files(prefix: &str) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let url = format!("{}?prefix={}", SIGNATURES_URL, prefix);
    let response = reqwest::blocking::get(&url)?;
    let text = response.text()?;

    let re = regex::Regex::new(&format!(r"<Key>({}[^<]+\.parquet)</Key>", prefix))?;
    let files: Vec<String> = re
        .captures_iter(&text)
        .map(|cap| format!("{}{}", SIGNATURES_URL, &cap[1]))
        .collect();

    Ok(files)
}

fn download_file(url: &str, output: &str) -> Result<(), Box<dyn std::error::Error>> {
    if Path::new(output).exists() {
        return Ok(());
    }

    println!("Downloading {}", url);
    let response = reqwest::blocking::get(url)?;
    let bytes = response.bytes()?;
    std::fs::write(output, &bytes)?;
    Ok(())
}
