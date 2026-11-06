//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{Context as _, Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::{edit_eq::EditEq, schema::Schema};

use crate::{
  error::SdspError,
  study::{
    Study,
    actions::{
      Action, ActionData, ActionDataTrait, ActionHash, AddSchema,
      UnvalidatedAction,
    },
  },
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditSchema {
  pub parent: ActionHash,
  pub schema: Schema,
}

impl EditSchema {
  pub fn with_name(mut self, name: &str) -> Self {
    self.schema = self.schema.with_name(name);
    self
  }
}

impl EditEq<AddSchema> for EditSchema {
  fn edit_eq(&self, other: &AddSchema) -> bool {
    self.schema.edit_eq(&other.schema)
  }
}

impl EditEq<EditSchema> for EditSchema {
  fn edit_eq(&self, other: &EditSchema) -> bool {
    self.schema.edit_eq(&other.schema)
  }
}

impl ActionDataTrait for EditSchema {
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
    let name = self.schema.name();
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
    let unchanged = match &parent.data {
      ActionData::AddSchema(x) => self.edit_eq(x),
      ActionData::EditSchema(x) => self.edit_eq(x),
      ActionData::RemoveSchema(_) => {
        let e = anyhow!("Schema {name:?} has been removed");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      _ => unreachable!("Unexpected action type in schema timeline"),
    };
    if unchanged {
      let e = anyhow!("Schema {name:?} is unchanged");
      return Err(e).context(SdspError::ActionCannotBeAdded);
    }
    study
      .schema_timelines
      .get_mut(name)
      .unwrap()
      .push(action.hash());
    study.schemas.insert(name.into(), self.schema.clone());
    Ok(())
  }
}
