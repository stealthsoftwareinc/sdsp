//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{Result, anyhow};
use hmac::{
  EagerHash, Hmac, KeyInit as _,
  digest::{FixedOutput as _, Output, OutputSizeUser, Update as _},
};
use num_traits::{ConstOne, ConstZero, PrimInt, Unsigned};
use rand::{TryCryptoRng, TryRng};
use sha2::Sha256;

/// RNG that conforms to HMAC_DRBG from NIST SP 800-90A.
///
/// The nonce and all entropy inputs are generated automatically using
/// `seed_rng`.
/// Reseeding is also performed automatically.
pub struct HmacRngCore<D: EagerHash, R> {
  seed_rng: R,
  key: Output<Hmac<D>>,
  v: Output<Hmac<D>>,
  reseed_counter: u64,
}

/// The maximum number of bytes per DRBG request.
///
/// When you call the `try_fill_bytes` method on an [`HmacRngCore`],
/// your output buffer is split into "requests" of at most this size,
/// which are processed in order.
pub const MAX_BYTES_PER_HMAC_DRBG_REQUEST: usize = 1 << 16;

const MAX_PERSONALIZATION_STRING_LENGTH: u64 = 1 << 32;

const RESEED_INTERVAL: u64 = 1 << 48;

impl<D, R> HmacRngCore<D, R>
where
  D: EagerHash + 'static,
  R: TryRng + 'static,
  R::Error: Send + Sync + 'static,
{
  fn new_hmac(&self) -> Hmac<D> {
    Hmac::new_from_slice(&self.key).unwrap()
  }

  fn update(&mut self, provided_data: &[u8]) {
    let mut hmac = self.new_hmac();
    hmac.update(&self.v);
    hmac.update(&[0]);
    hmac.update(provided_data);
    hmac.finalize_into(&mut self.key);
    let mut hmac = self.new_hmac();
    hmac.update(&self.v);
    hmac.finalize_into(&mut self.v);
    if provided_data.is_empty() {
      return;
    }
    let mut hmac = self.new_hmac();
    hmac.update(&self.v);
    hmac.update(&[1]);
    hmac.update(provided_data);
    hmac.finalize_into(&mut self.key);
    let mut hmac = self.new_hmac();
    hmac.update(&self.v);
    hmac.finalize_into(&mut self.v);
  }

  pub fn new(
    mut seed_rng: R,
    personalization_string: &[u8],
  ) -> Result<Self> {
    if u64::try_from(personalization_string.len())
      .map(|n| n > MAX_PERSONALIZATION_STRING_LENGTH)
      .unwrap_or(true)
    {
      return Err(anyhow!("HMAC_DRBG personalization string overflow"));
    }
    let mut entropy_input = Output::<D>::default();
    seed_rng.try_fill_bytes(&mut entropy_input)?;
    let mut nonce = Output::<D>::default();
    seed_rng.try_fill_bytes(&mut nonce)?;
    let mut seed_material = Vec::new();
    seed_material.extend_from_slice(&entropy_input);
    seed_material.extend_from_slice(&nonce);
    seed_material.extend_from_slice(personalization_string);
    let key = Output::<Hmac<D>>::default();
    let mut v = Output::<Hmac<D>>::default();
    v.fill(1);
    let mut rng = Self {
      seed_rng,
      key,
      v,
      reseed_counter: 1,
    };
    rng.update(&seed_material);
    Ok(rng)
  }
}

impl<D> HmacRngCore<D, ()>
where
  D: EagerHash + 'static,
{
  /// Returns how many bytes will be generated with `seed_rng` if a new
  /// [`HmacRngCore`] is created and used to generate `total_size` bytes
  /// by calling `try_fill_bytes` on chunks of size `chunk_size` (except
  /// for possibly the last chunk).
  pub fn seed_size<T>(total_size: T, chunk_size: T) -> Result<T>
  where
    T: ConstOne + ConstZero + PrimInt + Unsigned,
  {
    assert!(!chunk_size.is_zero());
    let overflow =
      || anyhow!("HmacRngCore::seed_size: Integer overflow");
    let requests_per_full_chunk =
      match T::from(MAX_BYTES_PER_HMAC_DRBG_REQUEST) {
        Some(max_bytes_per_request) => {
          let q = chunk_size / max_bytes_per_request;
          let r = chunk_size % max_bytes_per_request;
          if r.is_zero() {
            q
          } else {
            q.checked_add(&T::ONE).ok_or_else(overflow)?
          }
        }
        None => T::ONE,
      };
    let full_chunks = total_size / chunk_size;
    let partial_chunk_size = total_size % chunk_size;
    let partial_requests = if partial_chunk_size.is_zero() {
      T::ZERO
    } else {
      match T::from(MAX_BYTES_PER_HMAC_DRBG_REQUEST) {
        Some(max_bytes_per_request) => {
          let q = partial_chunk_size / max_bytes_per_request;
          let r = partial_chunk_size % max_bytes_per_request;
          if r.is_zero() {
            q
          } else {
            q.checked_add(&T::ONE).ok_or_else(overflow)?
          }
        }
        None => T::ONE,
      }
    };
    let requests = full_chunks.checked_mul(&requests_per_full_chunk);
    let requests = requests.ok_or_else(overflow)?;
    let requests = requests.checked_add(&partial_requests);
    let requests = requests.ok_or_else(overflow)?;
    let reseeds = match T::from(RESEED_INTERVAL) {
      Some(reseed_interval) => {
        requests.saturating_sub(T::ONE) / reseed_interval
      }
      None => T::ZERO,
    };
    let seed_rng_calls = reseeds.checked_add(&T::from(2).unwrap());
    let seed_rng_calls = seed_rng_calls.ok_or_else(overflow)?;
    let seed_rng_call_size =
      T::from(<D as OutputSizeUser>::output_size());
    let seed_rng_call_size = seed_rng_call_size.ok_or_else(overflow)?;
    let grand_total = seed_rng_calls.checked_mul(&seed_rng_call_size);
    let grand_total = grand_total.ok_or_else(overflow)?;
    Ok(grand_total)
  }
}

impl<D, R> TryRng for HmacRngCore<D, R>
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
    for request in dst.chunks_mut(MAX_BYTES_PER_HMAC_DRBG_REQUEST) {
      if self.reseed_counter > RESEED_INTERVAL {
        let mut seed_material = Output::<D>::default();
        self.seed_rng.try_fill_bytes(&mut seed_material)?;
        self.update(&seed_material);
        self.reseed_counter = 1;
      }
      for chunk in request.chunks_mut(<Hmac<D>>::output_size()) {
        let mut hmac = self.new_hmac();
        hmac.update(&self.v);
        hmac.finalize_into(&mut self.v);
        chunk.copy_from_slice(&self.v[..chunk.len()]);
      }
      self.update(&[]);
      self.reseed_counter += 1;
    }
    Ok(())
  }
}

impl<D, R> TryCryptoRng for HmacRngCore<D, R>
where
  D: EagerHash + 'static,
  R: TryCryptoRng + 'static,
  R::Error: Send + Sync + 'static,
{
}

#[cfg_attr(
  not(feature = "fips"),
  expect(dead_code, reason = "Completes the HMAC RNG API")
)]
pub type HmacRng<R = ()> = HmacRngCore<Sha256, R>;
