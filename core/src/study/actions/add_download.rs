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
pub struct AddDownloadCache {
  pub define_input_hash: ActionHash,
  pub output_party: SigPublicKey,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddDownload {
  pub parent: ActionHash,
  pub output_party: SigPublicKey,
  pub input_party_transport: InlineCiphertext<Transport>,
  pub output_party_transport: InlineCiphertext<Transport>,

  #[serde(skip)]
  pub cache: OnceLock<AddDownloadCache>,
}

impl ActionDataTrait for AddDownload {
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
    let parent_action = study.expect_action(&self.parent);
    let parent = match &parent_action.data {
      ActionData::DefineInput(x) => x,
      _ => {
        let e = anyhow!("Invalid add_download parent");
        return Err(e).context(SdspError::ActionIsCorrupt);
      }
    };
    if action.author != parent_action.author {
      let e = anyhow!("Author is not the input party");
      return Err(e).context(SdspError::ActionIsCorrupt);
    }
    let sharing_cache =
      parent.cache.get().unwrap().sharing.cache.get().unwrap();
    if !sharing_cache
      .output_party_keys
      .contains_key(&self.output_party)
    {
      let e =
        anyhow!("output_party is not an output party of the sharing");
      return Err(e).context(SdspError::ActionIsCorrupt);
    }
    study
      .transport_timelines
      .entry((self.parent, self.output_party.clone()))
      .or_default()
      .push(vec![action.hash()]);
    let _ = self.cache.set(AddDownloadCache {
      define_input_hash: self.parent,
      output_party: self.output_party.clone(),
    });
    Ok(())
  }
}
