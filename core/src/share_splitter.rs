//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{Context as _, Result, anyhow};
use rand::TryRng as _;

use crate::{
  buffered_hmac_rng::BufferedHmacRng,
  replay_rng::ReplayRng,
  schema::{Field, Schema},
  shared_record::SharedRecord,
  sharing::{Sharing, SharingScheme},
  zeroizing_vec::ZeroizingVec,
};

const XOR_CONTEXT: &[u8] = b"sdsp_xor_share";

/// Splits records into one share per output party.
pub struct ShareSplitter {
  schema: Schema,
  schemes: Vec<SharingScheme>,
  num_output_parties: usize,
  shared_record_size: usize,
  shares: ZeroizingVec<u8>,
  xor_rng: Option<BufferedHmacRng<ReplayRng>>,
  validate_only: bool,
}

impl ShareSplitter {
  pub fn new(
    schema: &Schema,
    sharing: &Sharing,
    xor_seed: Option<ZeroizingVec<u8>>,
  ) -> Result<Self> {
    let schemes: Vec<_> = schema
      .fields
      .iter()
      .map(|field| sharing.field_scheme(&field.name))
      .collect();
    let num_output_parties = sharing.output_parties.len();
    let shared_record_size = sharing.shared_record_size(schema)?;
    let shares_size = num_output_parties
      .checked_mul(shared_record_size)
      .ok_or_else(|| anyhow!("Shares buffer size overflow"))?;
    let shares = ZeroizingVec::filled(0, shares_size);
    let have_xor = schemes
      .iter()
      .any(|scheme| matches!(scheme, SharingScheme::Xor));
    let xor_rng = if have_xor && num_output_parties > 1 {
      let seed = xor_seed.ok_or_else(|| {
        anyhow!("xor_seed is required for this sharing")
      })?;
      let replay = ReplayRng::new(seed);
      let rng = BufferedHmacRng::new(replay, XOR_CONTEXT)
        .context("Error constructing XOR share RNG")?;
      Some(rng)
    } else {
      None
    };
    Ok(Self {
      schema: schema.clone(),
      schemes,
      num_output_parties,
      shared_record_size,
      shares,
      xor_rng,
      validate_only: false,
    })
  }

  /// Creates a splitter that can only be used for validation.
  pub fn new_validate_only(
    schema: &Schema,
    sharing: &Sharing,
  ) -> Result<Self> {
    let schemes: Vec<_> = schema
      .fields
      .iter()
      .map(|field| sharing.field_scheme(&field.name))
      .collect();
    let num_output_parties = sharing.output_parties.len();
    let shared_record_size = sharing.shared_record_size(schema)?;
    let shares = ZeroizingVec::filled(0, shared_record_size);
    Ok(Self {
      schema: schema.clone(),
      schemes,
      num_output_parties,
      shared_record_size,
      shares,
      xor_rng: None,
      validate_only: true,
    })
  }

  pub fn num_output_parties(&self) -> usize {
    self.num_output_parties
  }

  pub fn shared_record_size(&self) -> usize {
    self.shared_record_size
  }

  /// Splits one record into one share per output party.
  ///
  /// The fill closure is called once per field, in field order, as
  /// `fill(field_i, offset, field, scheme, slot)`, where offset is
  /// the slot's byte offset within the share. It must fill the slot
  /// with the field's bytes in the shared encoding.
  ///
  /// In validate-only mode, the share distribution is skipped, and the
  /// record is yielded unsplit, as a single share.
  pub fn split_record(
    &mut self,
    mut fill: impl FnMut(usize, usize, &Field, &SharingScheme, &mut [u8]),
  ) -> Result<SharedRecord<'_>> {
    let num_output_parties = self.num_output_parties;
    let shared_record_size = self.shared_record_size;
    let validate_only = self.validate_only;
    let (first_share, rest_shares) =
      self.shares.split_at_mut(shared_record_size);
    let mut offset = 0;
    for (field_i, scheme) in self.schemes.iter().enumerate() {
      let field = &self.schema.fields[field_i];
      let size = scheme.shared_field_size(field)?;
      let first_slot = &mut first_share[offset..][..size];
      fill(field_i, offset, field, scheme, first_slot);
      if validate_only {
        offset += size;
        continue;
      }
      match scheme {
        SharingScheme::Trivial => {
          for i in 0..num_output_parties - 1 {
            let offset = offset + i * shared_record_size;
            let slot = &mut rest_shares[offset..][..size];
            slot.copy_from_slice(first_slot);
          }
        }
        SharingScheme::Xor => {
          if let Some(xor_rng) = self.xor_rng.as_mut() {
            for i in 0..num_output_parties - 1 {
              let offset = offset + i * shared_record_size;
              let slot = &mut rest_shares[offset..][..size];
              xor_rng
                .try_fill_bytes(slot)
                .context("Error generating XOR slot")?;
              for j in 0..size {
                first_slot[j] ^= slot[j];
              }
            }
          }
        }
      }
      offset += size;
    }
    let num_shares = if validate_only { 1 } else { num_output_parties };
    Ok(SharedRecord {
      shares: &self.shares,
      num_shares,
      share_size: shared_record_size,
    })
  }
}
