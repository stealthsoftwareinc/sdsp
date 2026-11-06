//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::Result;

use crate::{
  data_hash::{DataDigest as _, DataHash, DataHasher},
  data_writer::DataWriter,
  detached_ciphertext::{
    DETACHED_PLAINTEXT_CHUNK_SIZE, DetachedCiphertext,
  },
  inline_ciphertext::InlineCiphertext,
  keys::{EncapsulatedKey, Encryptor, PublicKey},
  rng::Rng,
  zeroizing_vec::ZeroizingVec,
};

pub struct DetachedEncryptor {
  inner: Box<dyn DataWriter>,
  encryptor: Encryptor,
  enc: EncapsulatedKey,
  hasher: DataHasher,
  plaintext: ZeroizingVec<u8>,
  ciphertext: Vec<u8>,
  receiver_pk: PublicKey,
}

impl DetachedEncryptor {
  pub fn new(
    inner: Box<dyn DataWriter>,
    receiver_pk: PublicKey,
    rng: &mut Rng,
  ) -> Result<Self> {
    let (encryptor, enc) = receiver_pk.new_encryptor(rng)?;
    Ok(Self {
      inner,
      encryptor,
      enc,
      hasher: DataHasher::new(),
      plaintext: ZeroizingVec::new(),
      ciphertext: Vec::new(),
      receiver_pk,
    })
  }

  pub fn write(&mut self, mut data: &[u8]) -> Result<()> {
    let chunk_size = DETACHED_PLAINTEXT_CHUNK_SIZE;
    while !data.is_empty() {
      let n = data.len().min(chunk_size - self.plaintext.len());
      self.plaintext.extend_from_slice(&data[..n]);
      data = &data[n..];
      if self.plaintext.len() == chunk_size {
        self.ciphertext.clear();
        self
          .encryptor
          .encrypt_onto(&self.plaintext, &mut self.ciphertext)?;
        self.hasher.update(&self.ciphertext);
        self.inner.write(&self.ciphertext)?;
        self.plaintext.clear();
      }
    }
    Ok(())
  }

  pub fn finish(mut self, rng: &mut Rng) -> Result<DetachedCiphertext> {
    if !self.plaintext.is_empty() {
      self.ciphertext.clear();
      self
        .encryptor
        .encrypt_onto(&self.plaintext, &mut self.ciphertext)?;
      self.hasher.update(&self.ciphertext);
      self.inner.write(&self.ciphertext)?;
    }
    self.inner.finish()?;
    let hash = InlineCiphertext::encrypt(
      &self.receiver_pk,
      &DataHash(self.hasher.finalize().into()),
      rng,
    )?;
    Ok(DetachedCiphertext::new(self.enc, hash))
  }
}
