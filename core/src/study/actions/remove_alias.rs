//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{Context as _, Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::{
  error::SdspError,
  study::{
    Study,
    actions::{
      Action, ActionData, ActionDataTrait, ActionHash,
      UnvalidatedAction,
    },
  },
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveAlias {
  pub parent: ActionHash,
  pub alias: String,
}

impl ActionDataTrait for RemoveAlias {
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
    let create_study = study.expect_create_study();
    if action.author != create_study.author {
      let e = anyhow!("Studies are unrelated");
      return Err(e).context(SdspError::StudiesCannotBeMerged);
    }
    let alias = &self.alias;
    let parent = match study.try_get_alias_tip(alias) {
      Some(hash) => hash,
      None => {
        let e = anyhow!("Alias {alias:?} does not exist");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
    };
    if self.parent != parent {
      let e = anyhow!("Studies have diverged");
      return Err(e).context(SdspError::StudiesCannotBeMerged);
    }
    let parent = study.expect_action(&parent);
    match &parent.data {
      ActionData::AddAlias(_) | ActionData::EditAlias(_) => {
        study
          .alias_timelines
          .get_mut(alias)
          .unwrap()
          .push(action.hash());
        let party = study.aliases.remove(alias).unwrap();
        let set = study.aliases_r.get_mut(&party).unwrap();
        set.remove(alias);
        if set.is_empty() {
          study.aliases_r.remove(&party);
        }
      }
      ActionData::RemoveAlias(_) => {
        let e = anyhow!("Alias {alias:?} has already been removed");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      _ => unreachable!("Unexpected action type in alias timeline"),
    }
    Ok(())
  }
}
