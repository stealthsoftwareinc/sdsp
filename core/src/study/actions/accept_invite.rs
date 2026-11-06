//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{Context as _, Result, anyhow};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::{
  error::SdspError,
  keys::PublicKey,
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
pub struct AcceptInvite {
  pub parent: ActionHash,
  pub pk: PublicKey,
}

impl ActionDataTrait for AcceptInvite {
  fn parents(&self) -> Vec<ActionHash> {
    vec![self.parent]
  }

  fn validate(&self, action: &UnvalidatedAction) -> Result<()> {
    if action.author != *self.pk.sig_pk() {
      let e = anyhow!("Author mismatches announced public key");
      return Err(e).context(SdspError::ActionIsCorrupt);
    }
    Ok(())
  }

  fn validate_onto_study(
    &self,
    action: &Action,
    study: &mut Study,
  ) -> Result<()> {
    let party = &action.author;
    let parent = study.get_party_tip(party)?;
    if self.parent != parent {
      let e = anyhow!("Studies have diverged");
      return Err(e).context(SdspError::StudiesCannotBeMerged);
    }
    let parent = study.expect_action(&parent);
    match &parent.data {
      ActionData::InviteParty(_) => {
        if let Some(pk) = study.try_get_public_key(party)
          && self.pk != **pk
        {
          let e = anyhow!("Party {party} changed their encryption key");
          return Err(e).context(SdspError::ActionCannotBeAdded);
        }
        study
          .party_timelines
          .get_mut(party)
          .unwrap()
          .push(action.hash());
        study
          .joined_parties
          .insert(party.clone(), Arc::new(self.pk.clone()));
      }
      ActionData::UninviteParty(_) => {
        let e = anyhow!("Party {party} has been uninvited");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      ActionData::AcceptInvite(_) => {
        let e = anyhow!("Party {party} already accepted their invite");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      ActionData::RejectInvite(_) => {
        let e = anyhow!("Party {party} rejected their invite");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      ActionData::RemoveParty(_) => {
        let e = anyhow!("Party {party} has been removed");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      ActionData::LeaveStudy(_) => {
        let e = anyhow!("Party {party} left the study");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      _ => unreachable!("Unexpected action type in party timeline"),
    }
    Ok(())
  }
}
