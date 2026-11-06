//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::{
  collections::{BTreeMap, HashSet},
  sync::Arc,
};

use anyhow::{Context as _, Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::{
  edit_eq::EditEq,
  error::SdspError,
  sharing::{Sharing, SharingCache, SharingDirection, SharingScheme},
  study::{
    Study,
    actions::{
      Action, ActionData, ActionDataTrait, ActionHash, EditSharing,
      UnvalidatedAction,
    },
  },
};

pub(super) fn validate_sharing_parties(
  study: &Study,
  sharing: &Sharing,
) -> Result<()> {
  match sharing.direction {
    SharingDirection::OneToMany => {
      if sharing.input_parties.len() != 1 {
        let e = anyhow!(
          "A one-to-many sharing must have exactly one input party"
        );
        return Err(e).context(SdspError::ActionIsCorrupt);
      }
    }
    SharingDirection::ManyToOne => {
      if sharing.output_parties.len() != 1 {
        let e = anyhow!(
          "A many-to-one sharing must have exactly one output party"
        );
        return Err(e).context(SdspError::ActionIsCorrupt);
      }
      if sharing.input_parties.len() > 1 {
        if matches!(sharing.default_scheme, SharingScheme::Trivial) {
          let e = anyhow!(
            "A many-to-one sharing with more than one input party cannot use the trivial scheme"
          );
          return Err(e).context(SdspError::ActionIsCorrupt);
        }
        if let Some(schemes) = &sharing.schemes
          && schemes
            .values()
            .any(|s| matches!(s, SharingScheme::Trivial))
        {
          let e = anyhow!(
            "A many-to-one sharing with more than one input party cannot use the trivial scheme"
          );
          return Err(e).context(SdspError::ActionIsCorrupt);
        }
      }
    }
  }
  let schema = match &study.expect_action(&sharing.schema).data {
    ActionData::AddSchema(a) => a.schema.clone(),
    ActionData::EditSchema(a) => a.schema.clone(),
    _ => {
      let e = anyhow!("Invalid schema reference");
      return Err(e).context(SdspError::ActionIsCorrupt);
    }
  };
  let mut input_party_keys = BTreeMap::new();
  let mut output_party_keys = BTreeMap::new();
  for (parties, field, cache_map) in [
    (
      &sharing.input_parties,
      "input_parties",
      &mut input_party_keys,
    ),
    (
      &sharing.output_parties,
      "output_parties",
      &mut output_party_keys,
    ),
  ] {
    for hash in parties {
      let action = study.expect_action(hash);
      let sig_pk = match &action.data {
        ActionData::InviteParty(x) => x.party.clone(),
        ActionData::CreateStudy(x) => x.pk.sig_pk().clone(),
        _ => {
          let e = anyhow!(
            "Sharing {field} references an invalid party action"
          );
          return Err(e).context(SdspError::ActionIsCorrupt);
        }
      };
      let prev = cache_map.insert(sig_pk, *hash);
      if prev.is_some() {
        let e = anyhow!("Sharing {field} contains duplicate parties");
        return Err(e).context(SdspError::ActionIsCorrupt);
      }
    }
  }
  let _ = sharing.cache.set(SharingCache {
    schema: Arc::new(schema),
    input_party_keys,
    output_party_keys,
  });
  Ok(())
}

pub(super) fn validate_schemes(sharing: &Sharing) -> Result<()> {
  let Some(schemes) = &sharing.schemes else {
    return Ok(());
  };
  let fields: HashSet<&str> = sharing
    .cache
    .get()
    .unwrap()
    .schema
    .fields
    .iter()
    .map(|f| f.name.as_str())
    .collect();
  for field in schemes.keys() {
    if !fields.contains(field.as_str()) {
      let e = anyhow!(
        "Sharing references non-existent schema field {field:?}"
      );
      return Err(e).context(SdspError::ActionIsCorrupt);
    }
  }
  Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddSharing {
  pub parent: ActionHash,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rename: Option<ActionHash>,
  pub sharing: Sharing,
}

impl AddSharing {
  pub fn with_name(mut self, name: &str) -> Self {
    self.sharing = self.sharing.with_name(name);
    self
  }
}

impl EditEq<AddSharing> for AddSharing {
  fn edit_eq(&self, other: &AddSharing) -> bool {
    self.sharing.edit_eq(&other.sharing)
  }
}

impl EditEq<EditSharing> for AddSharing {
  fn edit_eq(&self, other: &EditSharing) -> bool {
    self.sharing.edit_eq(&other.sharing)
  }
}

impl ActionDataTrait for AddSharing {
  fn parents(&self) -> Vec<ActionHash> {
    let mut v = Vec::new();
    v.push(self.parent);
    v.push(self.sharing.schema);
    if let Some(rename) = self.rename {
      v.push(rename);
    }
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
    let parent = study
      .try_get_sharing_tip(name)
      .unwrap_or_else(|| create_study.hash());
    if self.parent != parent {
      let e = anyhow!("Studies have diverged");
      return Err(e).context(SdspError::StudiesCannotBeMerged);
    }
    let parent = study.expect_action(&parent);
    match &parent.data {
      ActionData::CreateStudy(_) | ActionData::RemoveSharing(_) => {}
      ActionData::AddSharing(_) | ActionData::EditSharing(_) => {
        let e = anyhow!("Sharing {name:?} already exists");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      _ => unreachable!("Unexpected action type in sharing timeline"),
    }
    if let Some(rename) = self.rename {
      if study.sharing_renames.contains(&rename) {
        let e = anyhow!("Conflicting sharing rename");
        return Err(e).context(SdspError::StudiesCannotBeMerged);
      }
      let remove = study.expect_action(&rename);
      let (old_name, remove_parent) = match &remove.data {
        ActionData::RemoveSharing(r) => (r.name.clone(), r.parent),
        _ => {
          let e = anyhow!("Invalid parent type");
          return Err(e).context(SdspError::ActionIsCorrupt);
        }
      };
      if *name == old_name {
        let e = anyhow!("Superfluous sharing rename");
        return Err(e).context(SdspError::ActionIsCorrupt);
      }
      let parent = study.expect_action(&remove_parent);
      let unchanged = match &parent.data {
        ActionData::AddSharing(x) => {
          self.edit_eq(&x.clone().with_name(name))
        }
        ActionData::EditSharing(x) => {
          self.edit_eq(&x.clone().with_name(name))
        }
        _ => unreachable!(),
      };
      if !unchanged {
        let e = anyhow!("Sharing renames cannot also edit");
        return Err(e).context(SdspError::ActionIsCorrupt);
      }
    }
    study
      .sharing_timelines
      .entry(name.into())
      .or_default()
      .push(action.hash());
    if let Some(rename) = self.rename {
      study.sharing_renames.insert(rename);
    }
    study.sharings.insert(name.into(), self.sharing.clone());
    Ok(())
  }
}
