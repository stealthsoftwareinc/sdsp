//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{Result, anyhow};

use crate::{
  data_hash::{DataDigest as _, DataHash, DataHasher},
  schema::Schema,
  share_splitter::ShareSplitter,
  shared_parser::SharedParser,
  shared_record::SharedRecord,
  sharing::Sharing,
  zeroizing_vec::ZeroizingVec,
};

/// A streaming raw parser that yields each record as a set of shares.
///
/// Besides parsing raw input files, this struct is also utilized for
/// parsing incoming share files. This is a clever reuse: an incoming
/// share file has the same format as a raw input file for a sharing
/// with one output party, so the same parsing works for both.
pub struct SharedRawParser {
  splitter: ShareSplitter,
  input: ZeroizingVec<u8>,
  input_i: usize,
  num_records: u64,
  hasher: DataHasher,
  eof: bool,
  hash: Option<DataHash>,
  error: Option<String>,
}

impl SharedRawParser {
  fn with_splitter(splitter: ShareSplitter) -> Self {
    Self {
      splitter,
      input: ZeroizingVec::new(),
      input_i: 0,
      num_records: 0,
      hasher: DataHasher::new(),
      eof: false,
      hash: None,
      error: None,
    }
  }

  pub fn new(
    schema: &Schema,
    sharing: &Sharing,
    xor_seed: Option<ZeroizingVec<u8>>,
  ) -> Result<Self> {
    let splitter = ShareSplitter::new(schema, sharing, xor_seed)?;
    Ok(Self::with_splitter(splitter))
  }

  /// Creates a parser that can only be used for validation.
  pub fn new_validate_only(
    schema: &Schema,
    sharing: &Sharing,
  ) -> Result<Self> {
    let splitter = ShareSplitter::new_validate_only(schema, sharing)?;
    Ok(Self::with_splitter(splitter))
  }
}

impl SharedParser for SharedRawParser {
  fn push_bytes(&mut self, bytes: &[u8]) {
    assert!(!self.eof, "push_bytes called after push_eof");
    self.hasher.update(bytes);
    if self.input_i > 0 {
      self.input.drop_front(self.input_i);
      self.input_i = 0;
    }
    self.input.extend_from_slice(bytes);
  }

  fn push_eof(&mut self) {
    assert!(!self.eof, "push_eof called after push_eof");
    self.eof = true;
  }

  fn pop_record(&mut self) -> Result<Option<SharedRecord<'_>>> {
    if let Some(s) = &self.error {
      return Err(anyhow!("{s}"));
    }
    let shared_record_size = self.splitter.shared_record_size();
    let available = self.input.len() - self.input_i;
    if available < shared_record_size {
      if self.eof {
        if available > 0 {
          let s = format!(
            "Trailing partial record: {available} bytes, expected a multiple of {}",
            shared_record_size,
          );
          let e = anyhow!("{s}");
          self.error = Some(s);
          return Err(e);
        }
        if self.hash.is_none() {
          self.hash =
            Some(DataHash(self.hasher.clone().finalize().into()));
        }
      }
      return Ok(None);
    }
    let start = self.input_i;
    let end = start + shared_record_size;
    self.input_i = end;
    self.num_records += 1;
    let record = &self.input[start..end];
    let shared = self.splitter.split_record(
      |_field_i, offset, _field, _scheme, slot| {
        slot.copy_from_slice(&record[offset..][..slot.len()]);
      },
    )?;
    Ok(Some(shared))
  }

  fn num_output_parties(&self) -> usize {
    self.splitter.num_output_parties()
  }

  fn num_records(&self) -> u64 {
    self.num_records
  }

  fn hash(&self) -> DataHash {
    self
      .hash
      .expect("SharedRawParser::hash(): Parsing is not done yet")
  }
}
