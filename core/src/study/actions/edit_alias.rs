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
pub struct EditAlias {
  pub parent: ActionHash,
  pub alias: String,
  pub party: SigPublicKey,
}

impl ActionDataTrait for EditAlias {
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
    let party = &self.party;
    if !study.invited_parties.contains(party) {
      let e = anyhow!("Party {party} is unknown to the study");
      return Err(e).context(SdspError::ActionCannotBeAdded);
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
    let unchanged = match &parent.data {
      ActionData::AddAlias(x) => x.party == *party,
      ActionData::EditAlias(x) => x.party == *party,
      ActionData::RemoveAlias(_) => {
        let e = anyhow!("Alias {alias:?} has been removed");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      _ => unreachable!("Unexpected action type in alias timeline"),
    };
    if unchanged {
      let e = anyhow!("Alias {alias:?} is unchanged");
      return Err(e).context(SdspError::ActionCannotBeAdded);
    }
    study
      .alias_timelines
      .get_mut(alias)
      .unwrap()
      .push(action.hash());
    let old_party =
      study.aliases.insert(alias.clone(), party.clone()).unwrap();
    let old_set = study.aliases_r.get_mut(&old_party).unwrap();
    old_set.remove(alias);
    if old_set.is_empty() {
      study.aliases_r.remove(&old_party);
    }
    study
      .aliases_r
      .entry(party.clone())
      .or_default()
      .insert(alias.clone());
    Ok(())
  }
}
