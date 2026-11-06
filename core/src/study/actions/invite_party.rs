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
pub struct InviteParty {
  pub parent: ActionHash,
  pub party: SigPublicKey,
}

impl ActionDataTrait for InviteParty {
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
    if *party == create_study.author {
      let e = anyhow!("The study creator is not invitable");
      return Err(e).context(SdspError::ActionCannotBeAdded);
    }
    let parent = study
      .try_get_party_tip(party)
      .unwrap_or_else(|| create_study.hash());
    if self.parent != parent {
      let e = anyhow!("Studies have diverged");
      return Err(e).context(SdspError::StudiesCannotBeMerged);
    }
    let parent = study.expect_action(&parent);
    match &parent.data {
      ActionData::CreateStudy(_)
      | ActionData::UninviteParty(_)
      | ActionData::RejectInvite(_)
      | ActionData::RemoveParty(_)
      | ActionData::LeaveStudy(_) => {
        study
          .party_timelines
          .entry(party.clone())
          .or_default()
          .push(action.hash());
        study.invited_parties.insert(party.clone());
      }
      ActionData::InviteParty(_) => {
        let e = anyhow!("Party {party} already has a pending invite");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      ActionData::AcceptInvite(_) => {
        let e = anyhow!("Party {party} accepted their invite");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      _ => unreachable!("Unexpected action type in party timeline"),
    }
    Ok(())
  }
}
