//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{Result, anyhow};

use crate::{
  data_reader::DataReader,
  detached_ciphertext::DetachedCiphertext,
  detached_decryptor::DetachedDecryptor,
  keys::SecretKey,
  schema::Schema,
  shared_parser::SharedParser as _,
  shared_raw_parser::SharedRawParser,
  sharing::{Sharing, SharingScheme},
  zeroizing_vec::ZeroizingVec,
};

struct Position {
  reader: Box<dyn DataReader>,
  decryptor: DetachedDecryptor,
  parser: SharedRawParser,
  pending: ZeroizingVec<u8>,
  pending_i: usize,
  bytes_read: u64,
  eof: bool,
}

/// Joins shares back into records.
///
/// This is the inverse of `ShareSplitter`.
pub struct ShareJoiner {
  positions: Vec<Position>,
  field_ends: Vec<usize>,
  schemes: Vec<SharingScheme>,
  shared_record_size: usize,
  combined: ZeroizingVec<u8>,
}

impl ShareJoiner {
  pub fn new(
    inputs: Vec<(Box<dyn DataReader>, DetachedCiphertext)>,
    sk: &SecretKey,
    schema: &Schema,
    sharing: &Sharing,
  ) -> Result<Self> {
    let mut field_ends = Vec::with_capacity(schema.fields.len());
    let mut schemes = Vec::with_capacity(schema.fields.len());
    let mut shared_record_size: usize = 0;
    for field in &schema.fields {
      let scheme = sharing.field_scheme(&field.name);
      let size = scheme.shared_field_size(field)?;
      shared_record_size = shared_record_size
        .checked_add(size)
        .ok_or_else(|| anyhow!("Shared record size overflow"))?;
      field_ends.push(shared_record_size);
      schemes.push(scheme);
    }

    let mut positions: Vec<Position> = Vec::with_capacity(inputs.len());
    for (reader, ctxt) in inputs {
      positions.push(Position {
        reader,
        decryptor: DetachedDecryptor::new(sk, &ctxt)?,
        parser: SharedRawParser::new(schema, sharing, None)?,
        pending: ZeroizingVec::new(),
        pending_i: 0,
        bytes_read: 0,
        eof: false,
      });
    }

    let combined = ZeroizingVec::filled(0, shared_record_size);

    Ok(Self {
      positions,
      field_ends,
      schemes,
      shared_record_size,
      combined,
    })
  }

  pub fn field_ends(&self) -> &[usize] {
    &self.field_ends
  }

  /// Joins and yields the next record.
  ///
  /// This reads, decrypts, and parses as much input as necessary to
  /// complete the next record, returning None after all input has
  /// been consumed.
  pub fn pop_record(&mut self) -> Result<Option<&[u8]>> {
    let mut buf = [0u8; 8192];
    loop {
      let complete = self.positions.iter().all(|p| {
        p.pending.len() - p.pending_i >= self.shared_record_size
      });
      if complete {
        self.combine();
        return Ok(Some(&self.combined));
      }

      if self.positions.iter().all(|p| p.eof) {
        let sizes: Vec<u64> =
          self.positions.iter().map(|p| p.bytes_read).collect();
        if sizes.windows(2).any(|w| w[0] != w[1]) {
          let e = anyhow!("Share sizes differ: {sizes:?}");
          return Err(e);
        }
        return Ok(None);
      }

      for pos in &mut self.positions {
        if pos.eof {
          continue;
        }
        let n = pos.reader.read(&mut buf)?;
        pos.bytes_read += n as u64;
        let pos_eof = n < buf.len();
        if n > 0 {
          pos.decryptor.push_bytes(&buf[..n])?;
        }
        if pos_eof {
          pos.decryptor.push_eof()?;
        }
        let plain = pos.decryptor.plaintext();
        pos.parser.push_bytes(plain);
        let plen = plain.len();
        pos.decryptor.consume_plaintext(plen);
        if pos_eof {
          pos.parser.push_eof();
          pos.eof = true;
        }
        if pos.pending_i > 0 {
          pos.pending.drop_front(pos.pending_i);
          pos.pending_i = 0;
        }
        while let Some(r) = pos.parser.pop_record()? {
          pos.pending.extend_from_slice(r.shares);
        }
      }
    }
  }

  fn combine(&mut self) {
    for field_i in 0..self.field_ends.len() {
      let start = if field_i == 0 {
        0
      } else {
        self.field_ends[field_i - 1]
      };
      let end = self.field_ends[field_i];
      match self.schemes[field_i] {
        SharingScheme::Trivial => {
          let p = &self.positions[0];
          let r = &p.pending[p.pending_i..][..self.shared_record_size];
          self.combined[start..end].copy_from_slice(&r[start..end]);
        }
        SharingScheme::Xor => {
          let p = &self.positions[0];
          let r = &p.pending[p.pending_i..][..self.shared_record_size];
          self.combined[start..end].copy_from_slice(&r[start..end]);
          for p in &self.positions[1..] {
            let r =
              &p.pending[p.pending_i..][..self.shared_record_size];
            for (i, &b) in r[start..end].iter().enumerate() {
              self.combined[start + i] ^= b;
            }
          }
        }
      }
    }
    for p in &mut self.positions {
      p.pending_i += self.shared_record_size;
    }
  }
}
