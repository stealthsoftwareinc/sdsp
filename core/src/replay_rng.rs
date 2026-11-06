//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use rand::{TryCryptoRng, TryRng};
use thiserror::Error;

use crate::zeroizing_vec::ZeroizingVec;

#[derive(Debug, Error)]
pub enum ReplayRngError {
  #[error("ReplayRng exhausted")]
  Exhausted,
}

/// RNG that yields bytes from a preloaded buffer.
pub struct ReplayRng {
  bytes: ZeroizingVec<u8>,
  pos: usize,
}

impl ReplayRng {
  pub fn new(bytes: ZeroizingVec<u8>) -> Self {
    Self { bytes, pos: 0 }
  }
}

impl TryRng for ReplayRng {
  type Error = ReplayRngError;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    let mut x = [0; 4];
    self.try_fill_bytes(&mut x)?;
    Ok(u32::from_le_bytes(x))
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    let mut x = [0; 8];
    self.try_fill_bytes(&mut x)?;
    Ok(u64::from_le_bytes(x))
  }

  fn try_fill_bytes(
    &mut self,
    dst: &mut [u8],
  ) -> Result<(), Self::Error> {
    let end = self.pos.checked_add(dst.len());
    let end = end.ok_or(ReplayRngError::Exhausted)?;
    let src = self.bytes.get(self.pos..end);
    let src = src.ok_or(ReplayRngError::Exhausted)?;
    dst.copy_from_slice(src);
    self.pos = end;
    Ok(())
  }
}

impl TryCryptoRng for ReplayRng {}
