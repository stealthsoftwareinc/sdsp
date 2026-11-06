//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::Result;
use hmac::EagerHash;
use num_traits::{ConstOne, ConstZero, PrimInt, Unsigned};
use rand::{TryCryptoRng, TryRng};
use sha2::Sha256;

use crate::{
  hmac_rng::{HmacRngCore, MAX_BYTES_PER_HMAC_DRBG_REQUEST},
  zeroizing_vec::ZeroizingVec,
};

/// An [`HmacRngCore`] that always issues maximally sized HMAC_DRBG
/// requests.
pub struct BufferedHmacRngCore<D: EagerHash, R> {
  inner: HmacRngCore<D, R>,
  buffer: ZeroizingVec<u8>,
  buffer_pos: usize,
}

impl<D, R> BufferedHmacRngCore<D, R>
where
  D: EagerHash + 'static,
  R: TryRng + 'static,
  R::Error: Send + Sync + 'static,
{
  pub fn new(
    seed_rng: R,
    personalization_string: &[u8],
  ) -> Result<Self> {
    Ok(Self {
      inner: HmacRngCore::new(seed_rng, personalization_string)?,
      buffer: ZeroizingVec::filled(0, MAX_BYTES_PER_HMAC_DRBG_REQUEST),
      buffer_pos: MAX_BYTES_PER_HMAC_DRBG_REQUEST,
    })
  }
}

impl<D> BufferedHmacRngCore<D, ()>
where
  D: EagerHash + 'static,
{
  /// Returns how many bytes will be generated with `seed_rng` if a new
  /// [`BufferedHmacRngCore`] is created and used to generate
  /// `total_size` bytes.
  pub fn seed_size<T>(total_size: T) -> Result<T>
  where
    T: ConstOne + ConstZero + PrimInt + Unsigned,
  {
    let chunk_size = T::from(MAX_BYTES_PER_HMAC_DRBG_REQUEST)
      .unwrap_or(total_size)
      .max(T::ONE);
    HmacRngCore::<D, ()>::seed_size(total_size, chunk_size)
  }
}

impl<D, R> TryRng for BufferedHmacRngCore<D, R>
where
  D: EagerHash + 'static,
  R: TryRng + 'static,
  R::Error: Send + Sync + 'static,
{
  type Error = R::Error;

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
    let mut n = 0;
    while n < dst.len() {
      if self.buffer_pos == self.buffer.len() {
        self.inner.try_fill_bytes(&mut self.buffer)?;
        self.buffer_pos = 0;
      }
      let k = (dst.len() - n).min(self.buffer.len() - self.buffer_pos);
      dst[n..][..k]
        .copy_from_slice(&self.buffer[self.buffer_pos..][..k]);
      self.buffer_pos += k;
      n += k;
    }
    Ok(())
  }
}

impl<D, R> TryCryptoRng for BufferedHmacRngCore<D, R>
where
  D: EagerHash + 'static,
  R: TryCryptoRng + 'static,
  R::Error: Send + Sync + 'static,
{
}

pub type BufferedHmacRng<R = ()> = BufferedHmacRngCore<Sha256, R>;
