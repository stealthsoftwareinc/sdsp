//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{Result, anyhow};

use crate::{
  data_hash::{DataDigest as _, DataHash, DataHasher},
  detached_ciphertext::{
    DETACHED_CIPHERTEXT_CHUNK_SIZE, DetachedCiphertext,
  },
  keys::{Decryptor, SecretKey},
  zeroizing_vec::ZeroizingVec,
};

pub struct DetachedDecryptor {
  decryptor: Decryptor,
  expected_hash: DataHash,
  hasher: DataHasher,
  ciphertext: ZeroizingVec<u8>,
  ciphertext_i: usize,
  plaintext: ZeroizingVec<u8>,
  plaintext_i: usize,
  eof: bool,
  error: Option<String>,
}

impl DetachedDecryptor {
  pub fn new(
    sk: &SecretKey,
    ciphertext: &DetachedCiphertext,
  ) -> Result<Self> {
    let decryptor = sk.decryptor(&ciphertext.enc)?;
    let expected_hash = ciphertext.hash.decrypt(sk)?;
    Ok(Self {
      decryptor,
      expected_hash,
      hasher: DataHasher::new(),
      ciphertext: ZeroizingVec::new(),
      ciphertext_i: 0,
      plaintext: ZeroizingVec::new(),
      plaintext_i: 0,
      eof: false,
      error: None,
    })
  }

  fn drain(&mut self) -> Result<()> {
    while self.ciphertext.len() - self.ciphertext_i
      > DETACHED_CIPHERTEXT_CHUNK_SIZE
    {
      let start = self.ciphertext_i;
      let end = start + DETACHED_CIPHERTEXT_CHUNK_SIZE;
      self.decryptor.decrypt_onto(
        &self.ciphertext[start..end],
        &mut self.plaintext,
      )?;
      self.ciphertext_i = end;
    }
    Ok(())
  }

  pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<()> {
    if let Some(s) = &self.error {
      return Err(anyhow!("{s}"));
    }
    assert!(!self.eof, "push_bytes called after push_eof");
    self.hasher.update(bytes);
    if self.ciphertext_i > 0 {
      self.ciphertext.drop_front(self.ciphertext_i);
      self.ciphertext_i = 0;
    }
    if self.plaintext_i > 0 {
      self.plaintext.drop_front(self.plaintext_i);
      self.plaintext_i = 0;
    }
    self.ciphertext.extend_from_slice(bytes);
    self.drain().map_err(|e| {
      let s = format!("{e:#}");
      let e = anyhow!("{s}");
      self.error = Some(s);
      e
    })
  }

  fn finalize(&mut self) -> Result<()> {
    let start = self.ciphertext_i;
    let end = self.ciphertext.len();
    if end > start {
      self.decryptor.decrypt_onto(
        &self.ciphertext[start..end],
        &mut self.plaintext,
      )?;
      self.ciphertext_i = end;
    }
    let actual = DataHash(self.hasher.clone().finalize().into());
    if actual != self.expected_hash {
      let e = anyhow!("Ciphertext hash mismatch");
      return Err(e);
    }
    Ok(())
  }

  pub fn push_eof(&mut self) -> Result<()> {
    if let Some(s) = &self.error {
      return Err(anyhow!("{s}"));
    }
    assert!(!self.eof, "push_eof called after push_eof");
    self.eof = true;
    self.finalize().map_err(|e| {
      let s = format!("{e:#}");
      let e = anyhow!("{s}");
      self.error = Some(s);
      e
    })
  }

  pub fn plaintext(&self) -> &[u8] {
    &self.plaintext[self.plaintext_i..]
  }

  pub fn consume_plaintext(&mut self, n: usize) {
    let available = self.plaintext.len() - self.plaintext_i;
    assert!(n <= available, "consume_plaintext past end");
    self.plaintext_i += n;
  }
}
