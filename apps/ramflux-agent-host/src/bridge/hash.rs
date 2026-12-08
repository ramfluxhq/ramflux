// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Contract SHA-256 encodings and bounded streaming verification.
use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::{
    fmt::Write as _,
    io::{Read, Write},
};

const HEX_BYTES: usize = 64;
const CHUNK_BYTES: usize = 64 * 1024;

fn encode(digest: &[u8]) -> Result<String> {
    if digest.len() != HEX_BYTES / 2 {
        return Err(Error::State);
    }
    let mut out = String::with_capacity(HEX_BYTES);
    for byte in digest {
        write!(&mut out, "{byte:02x}").map_err(|_| Error::State)?;
    }
    Ok(out)
}
pub(super) fn sha256_hex(bytes: &[u8]) -> Result<String> {
    encode(Sha256::digest(bytes).as_slice())
}
pub(super) fn copy_sha256(
    reader: &mut impl Read,
    writer: &mut impl Write,
    size: u64,
) -> Result<String> {
    let mut reader = reader.take(size.saturating_add(1));
    let mut digest = Sha256::new();
    let mut count = 0_u64;
    let mut chunk = vec![0_u8; CHUNK_BYTES];
    loop {
        let read = reader.read(&mut chunk).map_err(|_| Error::Storage)?;
        if read == 0 {
            break;
        }
        count = count
            .checked_add(u64::try_from(read).map_err(|_| Error::Limit)?)
            .ok_or(Error::Limit)?;
        if count > size {
            return Err(Error::EngineRejected);
        }
        let bytes = chunk.get(..read).ok_or(Error::State)?;
        digest.update(bytes);
        writer.write_all(bytes).map_err(|_| Error::Storage)?;
    }
    if count != size {
        return Err(Error::EngineRejected);
    }
    writer.flush().map_err(|_| Error::Storage)?;
    encode(digest.finalize().as_slice())
}
