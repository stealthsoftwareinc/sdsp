//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::sync::OnceLock;

use anyhow::{Context as _, Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::{
  error::SdspError,
  keys::SigPublicKey,
  study::{
    Study,
    actions::{
      Action, ActionData, ActionDataTrait, ActionHash,
      UnvalidatedAction,
    },
  },
};

#[derive(Clone, Debug)]
pub struct UploadFailedCache {
  #[expect(dead_code, reason = "Completes the transport context")]
  pub define_input_hash: ActionHash,
  #[expect(dead_code, reason = "Completes the transport context")]
  pub output_party: SigPublicKey,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadFailed {
  pub parent: ActionHash,

  #[serde(skip)]
  pub cache: OnceLock<UploadFailedCache>,
}

impl ActionDataTrait for UploadFailed {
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
    let parent = study.expect_action(&self.parent);
    let (define_input_hash, output_party) = match &parent.data {
      ActionData::AddDownload(parent_data) => {
        let cache = parent_data.cache.get().unwrap();
        (cache.define_input_hash, cache.output_party.clone())
      }
      ActionData::AddUpload(parent_data) => {
        let cache = parent_data.cache.get().unwrap();
        (cache.define_input_hash, cache.output_party.clone())
      }
      ActionData::UploadSucceeded(parent_data) => {
        let cache = parent_data.cache.get().unwrap();
        (cache.define_input_hash, cache.output_party.clone())
      }
      _ => {
        let e = anyhow!("Invalid upload_failed parent");
        return Err(e).context(SdspError::ActionIsCorrupt);
      }
    };
    let define_input = study.expect_action(&define_input_hash);
    if action.author != define_input.author {
      let e = anyhow!("Author is not the input party");
      return Err(e).context(SdspError::ActionIsCorrupt);
    }
    let Some(timelines) = study
      .transport_timelines
      .get_mut(&(define_input_hash, output_party.clone()))
    else {
      let e = anyhow!("Transport timeline does not exist");
      return Err(e).context(SdspError::ActionIsCorrupt);
    };
    // TODO: This is linear searching. Can we get a faster lookup here?
    let timeline = timelines
      .iter_mut()
      .find(|t| t.last() == Some(&self.parent));
    let timeline = match timeline {
      Some(t) => t,
      None => {
        let e = anyhow!("Studies have diverged");
        return Err(e).context(SdspError::StudiesCannotBeMerged);
      }
    };
    timeline.push(action.hash());
    let _ = self.cache.set(UploadFailedCache {
      define_input_hash,
      output_party,
    });
    Ok(())
  }
}
