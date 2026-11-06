//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::Context as _;
use anyhow::Result;
#[cfg(not(feature = "fips"))]
use rand::{SeedableRng as _, rngs::StdRng};
use rand::{TryCryptoRng, TryRng, rngs::SysRng};

#[cfg(feature = "fips")]
use crate::hmac_rng::HmacRng;

#[cfg(feature = "fips")]
type InnerRng = HmacRng<SysRng>;
#[cfg(not(feature = "fips"))]
type InnerRng = StdRng;

pub struct Rng(InnerRng);

#[cfg(feature = "fips")]
const RNG_CONTEXT: &[u8] = b"sdsp_v1_rng";

impl Rng {
  #[cfg(feature = "fips")]
  pub fn new() -> Result<Rng> {
    let rng = HmacRng::<_>::new(SysRng, RNG_CONTEXT);
    let rng = rng.context("Error initializing HmacRng")?;
    Ok(Rng(rng))
  }

  #[cfg(not(feature = "fips"))]
  pub fn new() -> Result<Rng> {
    let rng = StdRng::try_from_rng(&mut SysRng);
    let rng = rng.context("Error initializing StdRng")?;
    Ok(Rng(rng))
  }
}

impl TryRng for Rng {
  type Error = <InnerRng as TryRng>::Error;
  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    self.0.try_next_u32()
  }
  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    self.0.try_next_u64()
  }
  fn try_fill_bytes(
    &mut self,
    dst: &mut [u8],
  ) -> Result<(), Self::Error> {
    self.0.try_fill_bytes(dst)
  }
}
impl TryCryptoRng for Rng {}

impl rand_core_0_9_5::RngCore for Rng {
  fn next_u32(&mut self) -> u32 {
    TryRng::try_next_u32(self).expect("Error generating random bytes")
  }
  fn next_u64(&mut self) -> u64 {
    TryRng::try_next_u64(self).expect("Error generating random bytes")
  }
  fn fill_bytes(&mut self, dst: &mut [u8]) {
    TryRng::try_fill_bytes(self, dst)
      .expect("Error generating random bytes")
  }
}
impl rand_core_0_9_5::CryptoRng for Rng {}

impl rand_core_0_6_4::RngCore for Rng {
  fn next_u32(&mut self) -> u32 {
    TryRng::try_next_u32(self).expect("Error generating random bytes")
  }
  fn next_u64(&mut self) -> u64 {
    TryRng::try_next_u64(self).expect("Error generating random bytes")
  }
  fn fill_bytes(&mut self, dst: &mut [u8]) {
    TryRng::try_fill_bytes(self, dst)
      .expect("Error generating random bytes")
  }
  fn try_fill_bytes(
    &mut self,
    dst: &mut [u8],
  ) -> Result<(), rand_core_0_6_4::Error> {
    TryRng::try_fill_bytes(self, dst)
      .map_err(rand_core_0_6_4::Error::new)
  }
}
impl rand_core_0_6_4::CryptoRng for Rng {}
