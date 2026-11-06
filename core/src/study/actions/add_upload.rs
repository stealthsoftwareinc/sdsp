//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::sync::OnceLock;

use anyhow::{Context as _, Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::{
  error::SdspError,
  inline_ciphertext::InlineCiphertext,
  keys::SigPublicKey,
  study::{
    Study,
    actions::{
      Action, ActionData, ActionDataTrait, ActionHash,
      UnvalidatedAction,
    },
  },
  transports::Transport,
};

#[derive(Clone, Debug)]
pub struct AddUploadCache {
  pub define_input_hash: ActionHash,
  pub output_party: SigPublicKey,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddUpload {
  pub parent: ActionHash,
  pub input_party_transport: InlineCiphertext<Transport>,
  pub output_party_transport: InlineCiphertext<Transport>,

  #[serde(skip)]
  pub cache: OnceLock<AddUploadCache>,
}

impl ActionDataTrait for AddUpload {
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
    let parent = match &study.expect_action(&self.parent).data {
      ActionData::DefineInput(x) => x,
      _ => {
        let e = anyhow!("Invalid add_upload parent");
        return Err(e).context(SdspError::ActionIsCorrupt);
      }
    };
    let sharing_cache =
      parent.cache.get().unwrap().sharing.cache.get().unwrap();
    if !sharing_cache.output_party_keys.contains_key(&action.author) {
      let e = anyhow!("Author is not an output party of the sharing");
      return Err(e).context(SdspError::ActionIsCorrupt);
    }
    study
      .transport_timelines
      .entry((self.parent, action.author.clone()))
      .or_default()
      .push(vec![action.hash()]);
    let _ = self.cache.set(AddUploadCache {
      define_input_hash: self.parent,
      output_party: action.author.clone(),
    });
    Ok(())
  }
}
