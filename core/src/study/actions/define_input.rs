//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::{
  collections::BTreeMap,
  sync::{Arc, OnceLock},
};

use anyhow::{Context as _, Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::{
  data_format::DataFormat,
  data_hash::DataHash,
  data_size::DataSize,
  error::SdspError,
  inline_ciphertext::{InlineCiphertext, ValidateInlineCiphertext},
  keys::{PublicKey, SigPublicKey},
  schema::Schema,
  sharing::Sharing,
  study::{
    Study,
    actions::{
      Action, ActionData, ActionDataTrait, ActionHash, AddSchema,
      AddSharing, EditSchema, EditSharing, UnvalidatedAction,
    },
  },
  zeroizing_vec::ZeroizingVec,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputPartyData {
  /// The hash of the input file.
  ///
  /// This is used to verify that descendant actions of the
  /// [`DefineInput`] action that are supposed to be given the same
  /// input file as the [`DefineInput`] action are indeed given the same
  /// input file.
  pub input_hash: DataHash,

  /// The format of the input file.
  pub input_format: DataFormat,

  /// The seed to use for [`HmacRng`][a] for producing shares for fields
  /// that use [`SharingScheme::Xor`][b].
  ///
  /// [a]: crate::HmacRng
  /// [b]: crate::SharingScheme
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub xor_seed: Option<ZeroizingVec<u8>>,
}

impl ValidateInlineCiphertext for InputPartyData {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputPartyData {
  pub share_ciphertext_size: DataSize,
}

impl ValidateInlineCiphertext for OutputPartyData {}

#[derive(Clone, Debug)]
pub struct DefineInputCache {
  pub sharing_action: ActionHash,
  pub sharing: Arc<Sharing>,
  /// The resolved schema, available directly alongside the sharing.
  #[expect(dead_code, reason = "Completes the resolved input context")]
  pub schema: Arc<Schema>,
  pub party_action: ActionHash,
  pub party: Arc<PublicKey>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefineInput {
  pub parent: ActionHash,

  /// A serialized [`InputPartyData`] JSON object, encrypted for this
  /// input party itself.
  pub input_party_data: InlineCiphertext<InputPartyData>,

  /// A serialized [`OutputPartyData`] JSON object, encrypted for each
  /// output party.
  pub output_party_data:
    BTreeMap<SigPublicKey, InlineCiphertext<OutputPartyData>>,

  #[serde(skip)]
  pub cache: OnceLock<DefineInputCache>,
}

impl ActionDataTrait for DefineInput {
  fn parents(&self) -> Vec<ActionHash> {
    vec![self.parent]
  }

  fn validate(&self, _action: &UnvalidatedAction) -> Result<()> {
    Ok(())
  }

  fn validate_onto_study(
    &self,
    action: &Action,
    study: &mut Study,
  ) -> Result<()> {
    let cache = match &study.expect_action(&self.parent).data {
      ActionData::AddSharing(AddSharing { sharing, .. })
      | ActionData::EditSharing(EditSharing { sharing, .. }) => {
        let sharing_action = self.parent;
        let schema = match &study.expect_action(&sharing.schema).data {
          ActionData::AddSchema(AddSchema { schema, .. })
          | ActionData::EditSchema(EditSchema { schema, .. }) => schema,
          _ => {
            let e = anyhow!("Invalid schema reference");
            return Err(e).context(SdspError::ActionIsCorrupt);
          }
        };
        let Some(party_action) = sharing
          .cache
          .get()
          .unwrap()
          .input_party_keys
          .get(&action.author)
        else {
          let e =
            anyhow!("Author is not an input party of the sharing");
          return Err(e).context(SdspError::ActionIsCorrupt);
        };
        let party = study.get_public_key(&action.author)?.clone();
        DefineInputCache {
          sharing_action,
          sharing: Arc::new(sharing.clone()),
          schema: Arc::new(schema.clone()),
          party_action: *party_action,
          party,
        }
      }
      ActionData::DefineInput(parent) => {
        let cache = parent.cache.get().unwrap();
        if &action.author != cache.party.sig_pk() {
          let e = anyhow!("Author is not the input party");
          return Err(e).context(SdspError::ActionIsCorrupt);
        }
        cache.clone()
      }
      _ => {
        let e = anyhow!("Invalid define_input parent");
        return Err(e).context(SdspError::ActionIsCorrupt);
      }
    };
    for party in self.output_party_data.keys() {
      if !study.invited_parties.contains(party) {
        let e = anyhow!("Party {party} is unknown to the study");
        return Err(e).context(SdspError::ActionIsCorrupt);
      }
    }
    let parent = study
      .try_get_input_tip(cache.sharing_action, cache.party_action)
      .unwrap_or(cache.sharing_action);
    if self.parent != parent {
      let e = anyhow!("Studies have diverged");
      return Err(e).context(SdspError::StudiesCannotBeMerged);
    }
    study
      .input_timelines
      .entry((cache.sharing_action, cache.party_action))
      .or_default()
      .push(action.hash());
    let _ = self.cache.set(cache);
    Ok(())
  }
}
