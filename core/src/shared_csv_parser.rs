//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::Result;

use crate::{
  data_hash::DataHash, share_splitter::ShareSplitter,
  shared_parser::SharedParser, shared_record::SharedRecord,
  sharing::Sharing, typed_csv_parser::TypedCsvParser,
  zeroizing_vec::ZeroizingVec,
};

/// A streaming CSV parser that yields each record as a set of shares.
///
/// This is the share generator for one-to-many sharings, where the
/// input party splits a CSV file into one share per output party.
pub struct SharedCsvParser {
  inner: TypedCsvParser,
  splitter: ShareSplitter,
}

impl SharedCsvParser {
  pub fn new(
    inner: TypedCsvParser,
    sharing: &Sharing,
    xor_seed: Option<ZeroizingVec<u8>>,
  ) -> Result<Self> {
    let splitter =
      ShareSplitter::new(inner.schema(), sharing, xor_seed)?;
    Ok(Self { inner, splitter })
  }

  /// Creates a parser that can only be used for validation.
  pub fn new_validate_only(
    inner: TypedCsvParser,
    sharing: &Sharing,
  ) -> Result<Self> {
    let splitter =
      ShareSplitter::new_validate_only(inner.schema(), sharing)?;
    Ok(Self { inner, splitter })
  }
}

impl SharedParser for SharedCsvParser {
  fn push_bytes(&mut self, bytes: &[u8]) {
    self.inner.push_bytes(bytes);
  }

  fn push_eof(&mut self) {
    self.inner.push_eof();
  }

  fn pop_record(&mut self) -> Result<Option<SharedRecord<'_>>> {
    let record = match self.inner.pop_record()? {
      Some(record) => record,
      None => return Ok(None),
    };
    let shared = self.splitter.split_record(
      |field_i, _offset, field, scheme, slot| {
        let value = record.get(field_i).unwrap();
        value.serialize(&field.type_, scheme, slot);
      },
    )?;
    Ok(Some(shared))
  }

  fn num_output_parties(&self) -> usize {
    self.splitter.num_output_parties()
  }

  fn num_records(&self) -> u64 {
    self.inner.num_records()
  }

  fn hash(&self) -> DataHash {
    self.inner.hash()
  }
}
