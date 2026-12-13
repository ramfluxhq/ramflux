// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Sanitise one static square PNG. The decoder is `png`; this file does not parse chunks.

use crate::SdkError;

const MAX_INPUT: usize = 262_144;
const MAX_OUTPUT: usize = 262_144;
const MIN_PX: u32 = 64;
const MAX_PX: u32 = 512;
const DECODE_BYTES: usize = 8 * 1024 * 1024;
const RGBA_BYTES: usize = 1024 * 1024;

pub(crate) struct Sanitized {
    pub png: Vec<u8>,
    pub width: u16,
    pub height: u16,
}

pub(crate) fn sanitize(input: &[u8]) -> Result<Sanitized, SdkError> {
    if input.len() > MAX_INPUT {
        return Err(too_large());
    }
    let mut decoder = png::Decoder::new(std::io::Cursor::new(input));
    decoder.set_limits(png::Limits { bytes: DECODE_BYTES });
    decoder.set_transformations(
        png::Transformations::EXPAND | png::Transformations::STRIP_16 | png::Transformations::ALPHA,
    );
    let mut reader = decoder.read_info().map_err(|_| invalid())?;
    if reader.info().animation_control.is_some() || reader.info().frame_control.is_some() {
        return Err(invalid());
    }
    let (width, height) = reader.info().size();
    if width != height || !(MIN_PX..=MAX_PX).contains(&width) {
        return Err(invalid());
    }
    let Some(pixels) = reader.output_buffer_size() else {
        return Err(too_large());
    };
    if pixels > RGBA_BYTES {
        return Err(too_large());
    }
    let mut rgba = vec![0u8; pixels];
    let frame = reader.next_frame(&mut rgba).map_err(|_| invalid())?;
    if frame.width != width || frame.height != height {
        return Err(invalid());
    }
    let mut png_bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut png_bytes, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|_| invalid())?;
    writer.write_image_data(&rgba).map_err(|_| invalid())?;
    writer.finish().map_err(|_| invalid())?;
    if png_bytes.len() > MAX_OUTPUT {
        return Err(too_large());
    }
    let width = u16::try_from(width).map_err(|_| invalid())?;
    let height = u16::try_from(height).map_err(|_| invalid())?;
    Ok(Sanitized { png: png_bytes, width, height })
}

fn invalid() -> SdkError {
    super::refused("avatar_invalid_image", "avatar image is not a static square png")
}

fn too_large() -> SdkError {
    super::refused("avatar_too_large", "avatar image exceeds the beta size cap")
}
