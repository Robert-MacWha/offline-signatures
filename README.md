# Offline Signatures

Provides a rust crate for offline decoding of EVM abi-encoded signatures and calldata. The build process downloads sourcify's signature database, discards any uncommon signatures, and builds a minimal database that is bundled with the crate.
