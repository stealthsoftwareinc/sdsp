//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{Context as _, Result, anyhow};
use serde::{Deserialize, Serialize};

use super::add_sharing::{validate_schemes, validate_sharing_parties};
use crate::{
  edit_eq::EditEq,
  error::SdspError,
  sharing::Sharing,
  study::{
    Study,
    actions::{
      Action, ActionData, ActionDataTrait, ActionHash, AddSharing,
      UnvalidatedAction,
    },
  },
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditSharing {
  pub parent: ActionHash,
  pub sharing: Sharing,
}

impl EditSharing {
  pub fn with_name(mut self, name: &str) -> Self {
    self.sharing = self.sharing.with_name(name);
    self
  }
}

impl EditEq<AddSharing> for EditSharing {
  fn edit_eq(&self, other: &AddSharing) -> bool {
    self.sharing.edit_eq(&other.sharing)
  }
}

impl EditEq<EditSharing> for EditSharing {
  fn edit_eq(&self, other: &EditSharing) -> bool {
    self.sharing.edit_eq(&other.sharing)
  }
}

impl ActionDataTrait for EditSharing {
  fn parents(&self) -> Vec<ActionHash> {
    let mut v = Vec::new();
    v.push(self.parent);
    v.push(self.sharing.schema);
    v.extend(self.sharing.input_parties.iter().copied());
    v.extend(self.sharing.output_parties.iter().copied());
    v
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
    validate_sharing_parties(study, &self.sharing)?;
    validate_schemes(&self.sharing)?;
    let name = &self.sharing.name;
    let parent = study.get_sharing_tip(name)?;
    if self.parent != parent {
      let e = anyhow!("Studies have diverged");
      return Err(e).context(SdspError::StudiesCannotBeMerged);
    }
    let parent = study.expect_action(&parent);
    let unchanged = match &parent.data {
      ActionData::AddSharing(x) => self.edit_eq(x),
      ActionData::EditSharing(x) => self.edit_eq(x),
      ActionData::RemoveSharing(_) => {
        let e = anyhow!("Sharing {name:?} has been removed");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      _ => unreachable!("Unexpected action type in sharing timeline"),
    };
    if unchanged {
      let e = anyhow!("Sharing {name:?} is unchanged");
      return Err(e).context(SdspError::ActionCannotBeAdded);
    }
    study
      .sharing_timelines
      .get_mut(name)
      .unwrap()
      .push(action.hash());
    study.sharings.insert(name.into(), self.sharing.clone());
    Ok(())
  }
}
