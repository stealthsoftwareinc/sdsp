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
      Action, ActionData, ActionDataTrait, ActionHash, EditSchema,
      UnvalidatedAction,
    },
  },
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddSchema {
  pub parent: ActionHash,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rename: Option<ActionHash>,
  pub schema: Schema,
}

impl AddSchema {
  pub fn with_name(mut self, name: &str) -> Self {
    self.schema = self.schema.with_name(name);
    self
  }
}

impl EditEq<AddSchema> for AddSchema {
  fn edit_eq(&self, other: &AddSchema) -> bool {
    self.schema.edit_eq(&other.schema)
  }
}

impl EditEq<EditSchema> for AddSchema {
  fn edit_eq(&self, other: &EditSchema) -> bool {
    self.schema.edit_eq(&other.schema)
  }
}

impl ActionDataTrait for AddSchema {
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
    let name = self.schema.name();
    let parent = study
      .try_get_schema_tip(name)
      .unwrap_or_else(|| create_study.hash());
    if self.parent != parent {
      let e = anyhow!("Studies have diverged");
      return Err(e).context(SdspError::StudiesCannotBeMerged);
    }
    let parent = study.expect_action(&parent);
    match &parent.data {
      ActionData::CreateStudy(_) | ActionData::RemoveSchema(_) => {}
      ActionData::AddSchema(_) | ActionData::EditSchema(_) => {
        let e = anyhow!("Schema {name:?} already exists");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      _ => unreachable!("Unexpected action type in schema timeline"),
    }
    if let Some(rename) = self.rename {
      if study.schema_renames.contains(&rename) {
        let e = anyhow!("Conflicting schema rename");
        return Err(e).context(SdspError::StudiesCannotBeMerged);
      }
      let remove = study.expect_action(&rename);
      let (old_name, remove_parent) = match &remove.data {
        ActionData::RemoveSchema(r) => (r.name.clone(), r.parent),
        _ => {
          let e = anyhow!("Invalid parent type");
          return Err(e).context(SdspError::ActionIsCorrupt);
        }
      };
      if name == old_name {
        let e = anyhow!("Superfluous schema rename");
        return Err(e).context(SdspError::ActionIsCorrupt);
      }
      let parent = study.expect_action(&remove_parent);
      let unchanged = match &parent.data {
        ActionData::AddSchema(x) => {
          self.edit_eq(&x.clone().with_name(name))
        }
        ActionData::EditSchema(x) => {
          self.edit_eq(&x.clone().with_name(name))
        }
        _ => unreachable!(),
      };
      if !unchanged {
        let e = anyhow!("Schema renames cannot also edit");
        return Err(e).context(SdspError::ActionIsCorrupt);
      }
    }
    study
      .schema_timelines
      .entry(name.into())
      .or_default()
      .push(action.hash());
    if let Some(rename) = self.rename {
      study.schema_renames.insert(rename);
    }
    study.schemas.insert(name.into(), self.schema.clone());
    Ok(())
  }
}
