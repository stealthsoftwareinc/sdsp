//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::Result;

use crate::{data_hash::DataHash, shared_record::SharedRecord};

/// A streaming parser that yields each record as a set of shares.
pub trait SharedParser {
  fn push_bytes(&mut self, bytes: &[u8]);

  fn push_eof(&mut self);

  fn pop_record(&mut self) -> Result<Option<SharedRecord<'_>>>;

  /// Parses as many records as possible, throwing them away.
  fn validate(&mut self) -> Result<()> {
    while self.pop_record()?.is_some() {}
    Ok(())
  }

  fn num_output_parties(&self) -> usize;

  fn num_records(&self) -> u64;

  fn hash(&self) -> DataHash;
}
