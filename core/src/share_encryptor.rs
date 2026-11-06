//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{Result, anyhow};

use crate::{
  data_hash::DataHash, data_writer::DataWriter,
  detached_ciphertext::DetachedCiphertext,
  detached_encryptor::DetachedEncryptor, keys::PublicKey, rng::Rng,
  shared_parser::SharedParser,
};

/// A streaming wrapper around a [`SharedParser`] that encrypts and
/// writes out the shares.
///
/// Each output party can be given zero or more writers, and the
/// encrypted share for that party will be written to all of them.
pub struct ShareEncryptor {
  inner: Box<dyn SharedParser>,
  writers: Vec<Vec<DetachedEncryptor>>,
  expected_input_hash: DataHash,
  error: Option<String>,
}

impl ShareEncryptor {
  pub fn new(
    inner: Box<dyn SharedParser>,
    expected_input_hash: DataHash,
    public_keys: Vec<PublicKey>,
    writers: Vec<Vec<Box<dyn DataWriter>>>,
    rng: &mut Rng,
  ) -> Result<Self> {
    let n = inner.num_output_parties();
    assert_eq!(public_keys.len(), n);
    assert_eq!(writers.len(), n);
    let writers: Vec<Vec<DetachedEncryptor>> = writers
      .into_iter()
      .zip(public_keys)
      .map(|(ws, pk)| {
        ws.into_iter()
          .map(|w| DetachedEncryptor::new(w, pk.clone(), rng))
          .collect::<Result<Vec<_>>>()
      })
      .collect::<Result<_>>()?;
    Ok(Self {
      inner,
      writers,
      expected_input_hash,
      error: None,
    })
  }

  fn drain(&mut self) -> Result<()> {
    while let Some(record) = self.inner.pop_record()? {
      for (i, share) in record.iter().enumerate() {
        for w in &mut self.writers[i] {
          w.write(share)?;
        }
      }
    }
    Ok(())
  }

  pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<()> {
    if let Some(s) = &self.error {
      return Err(anyhow!("{s}"));
    }
    self.inner.push_bytes(bytes);
    self.drain().map_err(|e| {
      let s = format!("{e:#}");
      let e = anyhow!("{s}");
      self.error = Some(s);
      e
    })
  }

  pub fn push_eof(&mut self) -> Result<()> {
    if let Some(s) = &self.error {
      return Err(anyhow!("{s}"));
    }
    self.inner.push_eof();
    self.drain().map_err(|e| {
      let s = format!("{e:#}");
      let e = anyhow!("{s}");
      self.error = Some(s);
      e
    })?;
    if self.inner.hash() != self.expected_input_hash {
      let s = String::from("CSV hash mismatch");
      let e = anyhow!("{s}");
      self.error = Some(s);
      return Err(e);
    }
    Ok(())
  }

  pub fn finish(
    self,
    rng: &mut Rng,
  ) -> Result<Vec<Vec<DetachedCiphertext>>> {
    if let Some(s) = &self.error {
      return Err(anyhow!("{s}"));
    }
    self
      .writers
      .into_iter()
      .map(|ws| {
        ws.into_iter()
          .map(|w| w.finish(rng))
          .collect::<Result<Vec<_>>>()
      })
      .collect()
  }
}
