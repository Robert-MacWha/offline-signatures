#[derive(Debug, Clone)]
#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct Signature {
    pub selector: [u8; 4],
    pub hash_32: [u8; 32],
    pub text: String,
    pub count: u32,
}
