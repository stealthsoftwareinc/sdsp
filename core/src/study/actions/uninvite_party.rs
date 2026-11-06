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
pub struct UninviteParty {
  pub parent: ActionHash,
  pub party: SigPublicKey,
}

impl ActionDataTrait for UninviteParty {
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
    let parent = study.get_party_tip(party)?;
    if self.parent != parent {
      let e = anyhow!("Studies have diverged");
      return Err(e).context(SdspError::StudiesCannotBeMerged);
    }
    let parent = study.expect_action(&parent);
    match &parent.data {
      ActionData::InviteParty(_) => {
        study
          .party_timelines
          .get_mut(party)
          .unwrap()
          .push(action.hash());
      }
      ActionData::UninviteParty(_) => {
        let e = anyhow!("Party {party} has already been uninvited");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      ActionData::AcceptInvite(_) => {
        let e = anyhow!("Party {party} accepted their invite");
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
