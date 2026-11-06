//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::{Arc, OnceLock},
};

use anyhow::{Result, anyhow};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{
  edit_eq::EditEq,
  keys::SigPublicKey,
  schema::{Field, Schema},
  study::actions::ActionHash,
  util::de_err,
};

#[derive(Clone, Debug)]
pub struct SharingCache {
  pub schema: Arc<Schema>,
  pub input_party_keys: BTreeMap<SigPublicKey, ActionHash>,
  pub output_party_keys: BTreeMap<SigPublicKey, ActionHash>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SharingScheme {
  Trivial,
  Xor,
}

impl SharingScheme {
  pub fn shared_field_size(&self, field: &Field) -> Result<usize> {
    match self {
      Self::Trivial => Ok(field.type_.size()),
      Self::Xor => Ok(field.type_.size()),
    }
  }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SharingDirection {
  OneToMany,
  ManyToOne,
}

fn de_input_parties<'de, D>(
  deserializer: D,
) -> Result<BTreeSet<ActionHash>, D::Error>
where
  D: Deserializer<'de>,
{
  let set = BTreeSet::<ActionHash>::deserialize(deserializer)?;
  if set.is_empty() {
    return Err(de_err!(".input_parties must be non-empty"));
  }
  Ok(set)
}

fn de_output_parties<'de, D>(
  deserializer: D,
) -> Result<BTreeSet<ActionHash>, D::Error>
where
  D: Deserializer<'de>,
{
  let set = BTreeSet::<ActionHash>::deserialize(deserializer)?;
  if set.is_empty() {
    return Err(de_err!(".output_parties must be non-empty"));
  }
  Ok(set)
}

/// Defines a secret sharing between parties.
///
/// A [`Sharing`] is either one-to-many or many-to-one, as indicated by
/// `direction`.
/// A one-to-many [`Sharing`] has exactly one input party, and a
/// many-to-one [`Sharing`] has exactly one output party.
/// Both directions support having both one input party and one output
/// party.
///
/// In a one-to-many [`Sharing`], the input party splits a table into
/// shares and sends a share to each output party.
/// The [`SharingScheme`] information in the [`Sharing`] defines what
/// kind of sharing is performed, on a per-field basis.
///
/// In a many-to-one [`Sharing`], the input parties already hold shares
/// and send them unchanged to the output party, who combines them to
/// obtain the original table.
/// The [`SharingScheme`] information in the [`Sharing`] defines what
/// kind of sharing was already performed, on a per-field basis.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Sharing {
  pub name: String,

  /// The action that defines the schema of this sharing.
  ///
  /// This must be an
  /// [`AddSchema`](crate::study::actions::AddSchema)
  /// or
  /// [`EditSchema`](crate::study::actions::EditSchema)
  /// action.
  pub schema: ActionHash,

  pub direction: SharingDirection,

  #[serde(deserialize_with = "de_input_parties")]
  pub input_parties: BTreeSet<ActionHash>,

  #[serde(deserialize_with = "de_output_parties")]
  pub output_parties: BTreeSet<ActionHash>,

  pub default_scheme: SharingScheme,

  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub schemes: Option<BTreeMap<String, SharingScheme>>,

  #[serde(skip)]
  pub cache: OnceLock<SharingCache>,
}

impl<'de> Deserialize<'de> for Sharing {
  fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
  where
    D: Deserializer<'de>,
  {
    let this = Self::deserialize(deserializer)?;
    match this.direction {
      SharingDirection::OneToMany => {
        if this.input_parties.len() != 1 {
          return Err(de_err!(
            "A one-to-many sharing must have exactly one input party"
          ));
        }
      }
      SharingDirection::ManyToOne => {
        if this.output_parties.len() != 1 {
          return Err(de_err!(
            "A many-to-one sharing must have exactly one output party"
          ));
        }
        if this.input_parties.len() > 1 {
          if matches!(this.default_scheme, SharingScheme::Trivial) {
            return Err(de_err!(
              "A many-to-one sharing with more than one input party cannot use the trivial scheme"
            ));
          }
          if let Some(schemes) = &this.schemes
            && schemes
              .values()
              .any(|s| matches!(s, SharingScheme::Trivial))
          {
            return Err(de_err!(
              "A many-to-one sharing with more than one input party cannot use the trivial scheme"
            ));
          }
        }
      }
    }
    Ok(this)
  }
}

impl Serialize for Sharing {
  fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
  where
    S: Serializer,
  {
    Self::serialize(self, serializer)
  }
}

impl Sharing {
  pub fn with_name(mut self, name: &str) -> Self {
    self.name.replace_range(.., name);
    self
  }

  pub fn field_scheme(&self, field_name: &str) -> SharingScheme {
    self
      .schemes
      .as_ref()
      .and_then(|schemes| schemes.get(field_name))
      .copied()
      .unwrap_or(self.default_scheme)
  }

  pub fn shared_record_size(&self, schema: &Schema) -> Result<usize> {
    let mut shared_record_size: usize = 0;
    for field in &schema.fields {
      let scheme = self.field_scheme(&field.name);
      let shared_field_size = scheme.shared_field_size(field)?;
      shared_record_size = shared_record_size
        .checked_add(shared_field_size)
        .ok_or_else(|| anyhow!("Shared record size overflow"))?;
    }
    Ok(shared_record_size)
  }

  pub fn xor_shared_record_size(
    &self,
    schema: &Schema,
  ) -> Result<usize> {
    let mut xor_shared_record_size: usize = 0;
    for field in &schema.fields {
      let scheme = self.field_scheme(&field.name);
      if matches!(scheme, SharingScheme::Xor) {
        let shared_field_size = scheme.shared_field_size(field)?;
        xor_shared_record_size = xor_shared_record_size
          .checked_add(shared_field_size)
          .ok_or_else(|| anyhow!("Shared record size overflow"))?;
      }
    }
    Ok(xor_shared_record_size)
  }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharingCli {
  pub name: String,

  pub schema: String,

  pub direction: SharingDirection,

  pub input_parties: Vec<String>,

  pub output_parties: Vec<String>,

  pub default_scheme: SharingScheme,

  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub schemes: Option<BTreeMap<String, SharingScheme>>,
}

impl EditEq<Sharing> for Sharing {
  fn edit_eq(&self, other: &Self) -> bool {
    self.name == other.name
      && self.schema == other.schema
      && self.direction == other.direction
      && self.input_parties == other.input_parties
      && self.output_parties == other.output_parties
      && self.default_scheme == other.default_scheme
      && self.schemes == other.schemes
  }
}
