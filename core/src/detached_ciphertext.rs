//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{Result, anyhow};
use num_traits::{ConstZero, PrimInt, Unsigned};
use serde::{Deserialize, Serialize};
use serde_with::{
  base64::{Base64, UrlSafe},
  formats::Unpadded,
  serde_as,
};

use crate::{
  data_hash::DataHash,
  inline_ciphertext::InlineCiphertext,
  keys::{AEAD_TAG_SIZE, EncapsulatedKey, Encryptor},
};

pub(crate) const DETACHED_PLAINTEXT_CHUNK_SIZE: usize = 64 * 1024;
pub(crate) const DETACHED_CIPHERTEXT_CHUNK_SIZE: usize =
  DETACHED_PLAINTEXT_CHUNK_SIZE + AEAD_TAG_SIZE;

#[serde_as]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetachedCiphertext {
  #[serde_as(as = "Base64<UrlSafe, Unpadded>")]
  pub(crate) enc: EncapsulatedKey,

  /// The hash of the ciphertext, encrypted for the receiver.
  pub(crate) hash: InlineCiphertext<DataHash>,
}

impl DetachedCiphertext {
  pub(crate) fn new(
    enc: EncapsulatedKey,
    hash: InlineCiphertext<DataHash>,
  ) -> Self {
    Self { enc, hash }
  }

  pub fn ciphertext_size<T>(plaintext_size: T) -> Result<T>
  where
    T: ConstZero + PrimInt + Unsigned,
  {
    let overflow = || {
      anyhow!("DetachedCiphertext::ciphertext_size: Integer overflow")
    };
    let chunk_size =
      T::from(DETACHED_PLAINTEXT_CHUNK_SIZE).ok_or_else(overflow)?;
    let num_full_chunks = plaintext_size / chunk_size;
    let last_chunk_size = plaintext_size % chunk_size;
    let full_chunk_ciphertext_size =
      Encryptor::ciphertext_size(chunk_size)?;
    let mut ciphertext_size = num_full_chunks
      .checked_mul(&full_chunk_ciphertext_size)
      .ok_or_else(overflow)?;
    if last_chunk_size > T::ZERO {
      let last_chunk_ciphertext_size =
        Encryptor::ciphertext_size(last_chunk_size)?;
      ciphertext_size = ciphertext_size
        .checked_add(&last_chunk_ciphertext_size)
        .ok_or_else(overflow)?;
    }
    Ok(ciphertext_size)
  }
}
