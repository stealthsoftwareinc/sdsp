//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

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

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddAlias {
  pub parent: ActionHash,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rename: Option<ActionHash>,
  pub alias: String,
  pub party: SigPublicKey,
}

impl ActionDataTrait for AddAlias {
  fn parents(&self) -> Vec<ActionHash> {
    match self.rename {
      Some(rename) => vec![self.parent, rename],
      None => vec![self.parent],
    }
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
    let party = &self.party;
    if !study.invited_parties.contains(party) {
      let e = anyhow!("Party {party} is unknown to the study");
      return Err(e).context(SdspError::ActionCannotBeAdded);
    }
    let alias = &self.alias;
    let parent = study
      .try_get_alias_tip(alias)
      .unwrap_or_else(|| create_study.hash());
    if self.parent != parent {
      let e = anyhow!("Studies have diverged");
      return Err(e).context(SdspError::StudiesCannotBeMerged);
    }
    let parent = study.expect_action(&parent);
    match &parent.data {
      ActionData::CreateStudy(_) | ActionData::RemoveAlias(_) => {}
      ActionData::AddAlias(_) | ActionData::EditAlias(_) => {
        let e = anyhow!("Alias {alias:?} already exists");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      _ => unreachable!("Unexpected action type in alias timeline"),
    }
    if let Some(rename) = self.rename {
      if study.alias_renames.contains(&rename) {
        let e = anyhow!("Conflicting alias rename");
        return Err(e).context(SdspError::StudiesCannotBeMerged);
      }
      let remove = study.expect_action(&rename);
      let (old_alias, remove_parent) = match &remove.data {
        ActionData::RemoveAlias(r) => (r.alias.clone(), r.parent),
        _ => {
          let e = anyhow!("Invalid parent type");
          return Err(e).context(SdspError::ActionIsCorrupt);
        }
      };
      if *alias == old_alias {
        let e = anyhow!("Superfluous alias rename");
        return Err(e).context(SdspError::ActionIsCorrupt);
      }
      let parent = study.expect_action(&remove_parent);
      let unchanged = match &parent.data {
        ActionData::AddAlias(x) => x.party == *party,
        ActionData::EditAlias(x) => x.party == *party,
        _ => unreachable!(),
      };
      if !unchanged {
        let e = anyhow!("Alias renames cannot also edit");
        return Err(e).context(SdspError::ActionIsCorrupt);
      }
    }
    study
      .alias_timelines
      .entry(alias.clone())
      .or_default()
      .push(action.hash());
    if let Some(rename) = self.rename {
      study.alias_renames.insert(rename);
    }
    study.aliases.insert(alias.clone(), party.clone());
    study
      .aliases_r
      .entry(party.clone())
      .or_default()
      .insert(alias.clone());
    Ok(())
  }
}
