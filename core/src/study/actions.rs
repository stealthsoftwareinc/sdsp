//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

mod accept_invite;
mod add_alias;
mod add_download;
mod add_schema;
mod add_sharing;
mod add_upload;
mod create_study;
mod define_input;
mod download_failed;
mod download_succeeded;
mod edit_alias;
mod edit_schema;
mod edit_sharing;
mod invite_party;
mod leave_study;
mod reject_invite;
mod remove_alias;
mod remove_party;
mod remove_schema;
mod remove_sharing;
mod uninvite_party;
mod upload_failed;
mod upload_succeeded;

pub use accept_invite::AcceptInvite;
pub use add_alias::AddAlias;
pub use add_download::AddDownload;
pub use add_schema::AddSchema;
pub use add_sharing::AddSharing;
pub use add_upload::AddUpload;
pub use create_study::CreateStudy;
pub use define_input::{DefineInput, InputPartyData, OutputPartyData};
pub use download_failed::DownloadFailed;
pub use download_succeeded::DownloadSucceeded;
pub use edit_alias::EditAlias;
pub use edit_schema::EditSchema;
pub use edit_sharing::EditSharing;
pub use invite_party::InviteParty;
pub use leave_study::LeaveStudy;
pub use reject_invite::RejectInvite;
pub use remove_alias::RemoveAlias;
pub use remove_party::RemoveParty;
pub use remove_schema::RemoveSchema;
pub use remove_sharing::RemoveSharing;
pub use uninvite_party::UninviteParty;
pub use upload_failed::UploadFailed;
pub use upload_succeeded::UploadSucceeded;

use anyhow::{Context as _, Result};
use chrono::{DateTime, Utc};
use core::marker::PhantomData;
use enum_dispatch::enum_dispatch;
use serde::{Deserialize, Serialize};
use serde_with::{
  base64::{Base64, UrlSafe},
  formats::Unpadded,
  serde_as,
};
use sha2::{Digest as _, Sha256};

use crate::{
  keys::{SecretKey, SigPublicKey, Signature},
  study::Study,
};

/// The hash of an action.
#[serde_as]
#[derive(
  Copy,
  Clone,
  Debug,
  PartialEq,
  Eq,
  PartialOrd,
  Ord,
  Hash,
  Serialize,
  Deserialize,
)]
#[serde(transparent)]
pub struct ActionHash(
  #[serde_as(as = "Base64<UrlSafe, Unpadded>")] pub [u8; 32],
);

#[derive(Clone)]
pub struct Unvalidated;
#[derive(Clone)]
pub struct Validated;
pub trait IsUnvalidated {}
impl IsUnvalidated for Unvalidated {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(
  bound(serialize = "", deserialize = "V: IsUnvalidated"),
  deny_unknown_fields
)]
pub struct Action<V = Validated> {
  /// The author of this action.
  pub author: SigPublicKey,

  /// The time this action was created.
  ///
  /// This field is only informational and does not affect validity.
  /// A mischievous party could set this field to any value and it
  /// wouldn't affect the study.
  pub time: DateTime<Utc>,

  /// The main data of this action.
  pub data: ActionData,

  /// The signature of this action.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub signature: Option<Signature>,

  #[serde(skip)]
  hash: Option<ActionHash>,

  #[serde(skip)]
  _phantom: PhantomData<V>,
}

pub type UnvalidatedAction = Action<Unvalidated>;

#[enum_dispatch]
trait ActionDataTrait {
  fn parents(&self) -> Vec<ActionHash>;

  /// Validates the `data` member of an `UnvalidatedAction`.
  ///
  /// `self` is the inner value of the `data` member, and `action` is
  /// the containing `UnvalidatedAction`.
  /// A call looks like `action.data.validate(&action)`.
  ///
  /// This is a private function that's implemented by each type of
  /// `ActionData` in its own submodule.
  /// For example, `CreateStudy` implements this function in
  /// `src/study/actions/create_study.rs`.
  /// Callers outside `src/study/actions` will call the public
  /// `action.validate()` function, which uses this function as part of
  /// the process of validating and transforming an `UnvalidatedAction`
  /// into an `Action`.
  fn validate(&self, action: &UnvalidatedAction) -> Result<()>;

  /// Validates an action against a study and applies its effects.
  ///
  /// Implementations should be permissive about currentness: they
  /// should accept an action even if it references outdated actions.
  /// For example, an AddSharing action that references a schema that
  /// has already been edited or removed should still be accepted.
  /// This is what allows two studies to be merged together properly
  /// when one side has outdated but newly seen actions.
  ///
  /// Currentness is a higher level concern.
  /// For example, CLI commands create new actions against the current
  /// state, and higher level questions like "what sharings are still
  /// pending?" require looking at the DAG as a whole.
  fn validate_onto_study(
    &self,
    action: &Action,
    study: &mut Study,
  ) -> Result<()>;
}

#[enum_dispatch(ActionDataTrait)]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionData {
  AcceptInvite,
  AddAlias,
  AddDownload,
  AddSchema,
  AddSharing,
  AddUpload,
  CreateStudy,
  DefineInput,
  DownloadFailed,
  DownloadSucceeded,
  EditAlias,
  EditSchema,
  EditSharing,
  InviteParty,
  LeaveStudy,
  RejectInvite,
  RemoveAlias,
  RemoveParty,
  UninviteParty,
  RemoveSchema,
  RemoveSharing,
  UploadFailed,
  UploadSucceeded,
}

impl<V> Action<V> {
  fn canonicalize(&self) -> Result<Vec<u8>> {
    serde_json_canonicalizer::to_vec(self)
      .context("Failed to canonicalize action")
  }
}

impl UnvalidatedAction {
  /// Validates this action in isolation.
  pub fn validate(mut self) -> Result<Action> {
    let signature = self
      .signature
      .take()
      .context("Cannot validate an unsigned action")?;
    self.author.verify(&self.canonicalize()?, &signature)?;
    self.data.validate(&self)?;
    let mut action = Action {
      author: self.author,
      time: self.time,
      data: self.data,
      signature: Some(signature),
      hash: None,
      _phantom: PhantomData,
    };
    let hash = Sha256::digest(action.canonicalize()?);
    action.hash = Some(ActionHash(hash.into()));
    Ok(action)
  }
}

impl Action {
  pub fn new(sk: &SecretKey, data: ActionData) -> Result<Self> {
    let pk = sk.pk();
    let mut action = UnvalidatedAction {
      author: pk.sig_pk().clone(),
      time: Utc::now(),
      data,
      signature: None,
      hash: None,
      _phantom: PhantomData,
    };
    action.signature = Some(sk.sign(&action.canonicalize()?)?);
    action.validate()
  }

  pub fn hash(&self) -> ActionHash {
    self.hash.unwrap()
  }

  pub fn parents(&self) -> Vec<ActionHash> {
    self.data.parents()
  }

  pub fn validate_onto_study(&self, study: &mut Study) -> Result<()> {
    self.data.validate_onto_study(self, study)
  }
}

impl From<&Action> for ActionHash {
  fn from(action: &Action) -> ActionHash {
    action.hash()
  }
}
