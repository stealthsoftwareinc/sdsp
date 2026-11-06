//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use core::marker::PhantomData;

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_with::{
  base64::{Base64, UrlSafe},
  formats::Unpadded,
  serde_as,
};

use crate::{
  keys::{EncapsulatedKey, PublicKey, SecretKey},
  rng::Rng,
  zeroizing_vec::ZeroizingVec,
};

#[serde_as]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineCiphertext<T> {
  #[serde_as(as = "Base64<UrlSafe, Unpadded>")]
  enc: EncapsulatedKey,

  #[serde_as(as = "Base64<UrlSafe, Unpadded>")]
  ct: Vec<u8>,

  #[serde(skip)]
  _phantom: PhantomData<T>,
}

impl<T: Serialize> InlineCiphertext<T> {
  pub fn encrypt(
    receiver_pk: &PublicKey,
    plaintext: &T,
    rng: &mut Rng,
  ) -> Result<Self> {
    let mut bytes = ZeroizingVec::new();
    serde_json::to_writer(&mut bytes, plaintext).context(
      "InlineCiphertext::encrypt: Error serializing plaintext",
    )?;
    let (mut encryptor, enc) = receiver_pk.new_encryptor(rng)?;
    let ct = encryptor.encrypt(&bytes)?;
    Ok(Self {
      enc,
      ct,
      _phantom: PhantomData,
    })
  }
}

/// Validation method that runs during [`InlineCiphertext::decrypt`].
///
/// This is needed because only the recipient is able to decrypt the
/// inline ciphertext and validate it.
pub trait ValidateInlineCiphertext {
  fn validate(&self) -> Result<()> {
    Ok(())
  }
}

impl<T: DeserializeOwned + ValidateInlineCiphertext>
  InlineCiphertext<T>
{
  pub fn decrypt(&self, sk: &SecretKey) -> Result<T> {
    let mut decryptor = sk.decryptor(&self.enc)?;
    let plaintext = decryptor.decrypt(&self.ct)?;
    let value: T = serde_json::from_slice(&plaintext).context(
      "InlineCiphertext::decrypt: Error deserializing plaintext",
    )?;
    value.validate()?;
    Ok(value)
  }
}
