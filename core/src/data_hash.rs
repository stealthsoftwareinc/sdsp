//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use serde::{Deserialize, Serialize};
use serde_with::{
  base64::{Base64, UrlSafe},
  formats::Unpadded,
  serde_as,
};
use sha2::{
  Sha256,
  digest::{OutputSizeUser, typenum::Unsigned},
};

use crate::inline_ciphertext::ValidateInlineCiphertext;

pub type DataHasher = Sha256;

pub use sha2::Digest as DataDigest;

pub const DATA_HASH_SIZE: usize =
  <DataHasher as OutputSizeUser>::OutputSize::USIZE;

#[serde_as]
#[derive(
  Clone,
  Copy,
  Debug,
  Deserialize,
  Eq,
  Hash,
  Ord,
  PartialEq,
  PartialOrd,
  Serialize,
)]
#[serde(transparent)]
pub struct DataHash(
  #[serde_as(as = "Base64<UrlSafe, Unpadded>")] pub [u8; DATA_HASH_SIZE],
);

impl ValidateInlineCiphertext for DataHash {}
