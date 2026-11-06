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
pub struct RemoveSchema {
  pub parent: ActionHash,
  pub name: String,
}

impl ActionDataTrait for RemoveSchema {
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
    let name = &self.name;
    let parent = match study.try_get_schema_tip(name) {
      Some(hash) => hash,
      None => {
        let e = anyhow!("Schema {name:?} does not exist");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
    };
    if self.parent != parent {
      let e = anyhow!("Studies have diverged");
      return Err(e).context(SdspError::StudiesCannotBeMerged);
    }
    let parent = study.expect_action(&parent);
    match &parent.data {
      ActionData::AddSchema(_) | ActionData::EditSchema(_) => {
        study
          .schema_timelines
          .get_mut(name)
          .unwrap()
          .push(action.hash());
        study.schemas.remove(name);
      }
      ActionData::RemoveSchema(_) => {
        let e = anyhow!("Schema {name:?} has already been removed");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      _ => unreachable!("Unexpected action type in schema timeline"),
    }
    Ok(())
  }
}
