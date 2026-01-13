pub mod signature;

use alloy::dyn_abi::JsonAbiExt;
use alloy::json_abi::Function;
pub use signature::Signature;
use std::collections::HashMap;
use std::sync::OnceLock;

const SIGNATURES_COMPRESSED: &[u8] = include_bytes!("../signatures.rkyv.zst");
static SIGNATURES: OnceLock<HashMap<[u8; 4], Vec<Signature>>> = OnceLock::new();

fn load_signatures() -> HashMap<[u8; 4], Vec<Signature>> {
    let decompressed =
        zstd::decode_all(SIGNATURES_COMPRESSED).expect("Failed to decompress signatures");

    let archived = unsafe {
        rkyv::access_unchecked::<rkyv::Archived<HashMap<[u8; 4], Vec<Signature>>>>(&decompressed)
    };
    rkyv::deserialize::<HashMap<[u8; 4], Vec<Signature>>, rkyv::rancor::Error>(archived)
        .expect("Failed to deserialize signatures")
}

/// Get all signatures matching a 4-byte selector
pub fn get_by_selector(selector: &[u8; 4]) -> Option<&'static [Signature]> {
    let db = SIGNATURES.get_or_init(load_signatures);
    db.get(selector).map(|v| v.as_slice())
}

/// Get a single signature by its 32-byte hash
pub fn get_by_hash(hash: &[u8; 32]) -> Option<&'static Signature> {
    let db = SIGNATURES.get_or_init(load_signatures);
    let selector = [hash[0], hash[1], hash[2], hash[3]];
    db.get(&selector)?.iter().find(|sig| &sig.hash_32 == hash)
}

/// Return the decoded function from the given calldata, if any
pub fn get_function(calldata: &[u8]) -> Option<Function> {
    if calldata.len() < 4 {
        return None;
    }

    let selector: [u8; 4] = calldata[0..4].try_into().unwrap();
    let input_data = &calldata[4..];

    let signatures = get_by_selector(&selector)?;

    for sig in signatures {
        if let Ok(function) = Function::parse(&sig.text) {
            if let Ok(_) = function.abi_decode_input(input_data) {
                return Some(function);
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use alloy::hex;

    use super::*;

    // ERC-20 transfer(address,uint256) selector
    const TRANSFER_SELECTOR: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];

    // Full keccak256 hash of "transfer(address,uint256)"
    const TRANSFER_HASH: [u8; 32] = [
        169, 5, 156, 187, 42, 176, 158, 178, 25, 88, 63, 74, 89, 165, 208, 98, 58, 222, 52, 109,
        150, 43, 205, 78, 70, 177, 29, 160, 71, 201, 4, 155,
    ];

    #[test]
    fn test_get_by_hash_transfer() {
        let result = get_by_hash(&TRANSFER_HASH);
        assert!(result.is_some(), "Should find signature by hash");

        let sig = result.unwrap();
        assert_eq!(sig.selector, TRANSFER_SELECTOR);
        assert_eq!(sig.hash_32, TRANSFER_HASH);
    }

    #[test]
    fn test_get_by_selector_transfer() {
        let results = get_by_selector(&TRANSFER_SELECTOR);
        assert!(results.is_some(), "Should find transfer signatures");

        let sigs = results.unwrap();
        assert!(
            !sigs.is_empty(),
            "Should have at least one transfer signature"
        );

        let has_transfer = sigs.iter().any(|sig| sig.text.contains("transfer"));
        assert!(has_transfer, "Should contain a transfer signature");

        for sig in sigs {
            assert_eq!(sig.selector, TRANSFER_SELECTOR);
        }
    }

    #[test]
    fn test_get_function_transfer() {
        let calldata = hex!(
            "0xa9059cbb0000000000000000000000002df9b935c44057ac240634c7536511d8aa03028d00000000000000000000000000000000000000000000000000000000099bb780"
        );

        let function = get_function(&calldata);
        assert!(function.is_some(), "Should decode transfer function");
        let function = function.unwrap();
        assert_eq!(function.name, "transfer");
    }
}
