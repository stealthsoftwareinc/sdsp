//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

pub mod actions;

use anyhow::{Context as _, Result, anyhow};
use std::{
  collections::{BTreeMap, BTreeSet, HashMap, HashSet},
  fs,
  io::{Read, Write},
  path::Path,
  sync::Arc,
};

use crate::{
  data_size::DataSize,
  detached_ciphertext::DetachedCiphertext,
  error::SdspError,
  inline_ciphertext::InlineCiphertext,
  keys::{PublicKey, SecretKey, SigPublicKey},
  rng::Rng,
  schema::Schema,
  sharing::Sharing,
  transports::Transport,
  util::write_file,
};
use actions::{
  AcceptInvite, Action, ActionData, ActionHash, AddAlias, AddDownload,
  AddSchema, AddSharing, AddUpload, CreateStudy, DefineInput,
  DownloadFailed, DownloadSucceeded, EditAlias, EditSchema,
  EditSharing, InputPartyData, InviteParty, LeaveStudy,
  OutputPartyData, RejectInvite, RemoveAlias, RemoveParty,
  RemoveSchema, RemoveSharing, UninviteParty, UnvalidatedAction,
  UploadFailed, UploadSucceeded,
};

/// An unvalidated study.
pub struct UnvalidatedStudy {
  actions: Vec<UnvalidatedAction>,
}

impl UnvalidatedStudy {
  fn new() -> Self {
    Self {
      actions: Vec::new(),
    }
  }

  /// Deserializes a study from JSON Lines form.
  ///
  /// We parse the study as generic JSON first so we can do an initial
  /// scan looking only for the study file version.
  /// This lets us produce a better error message in some cases.
  /// For example, if a new version adds a new field, we can produce a
  /// version error instead of a confusing "unknown field" error.
  fn from_actions(actions: Vec<serde_json::Value>) -> Result<Self> {
    let file_version = actions.iter().find_map(|v| {
      v.get("data")?.get("create_study")?.get("version")?.as_str()
    });
    if let Some(file_version) = file_version {
      CreateStudy::check_version(file_version)?;
    }
    let mut study = Self::new();
    for action in actions {
      let action = serde_json::from_value(action);
      let action = action.context("Failed to parse action")?;
      study.actions.push(action);
    }
    Ok(study)
  }

  /// Deserializes a study from JSON Lines form.
  ///
  /// Arbitrary whitespace is tolerated, so the input need not be in
  /// strict JSON Lines form.
  pub fn from_reader<R: Read>(reader: R) -> Result<Self> {
    Self::from_actions(
      serde_json::Deserializer::from_reader(reader)
        .into_iter::<serde_json::Value>()
        .collect::<serde_json::Result<Vec<_>>>()
        .context("Failed to parse action")?,
    )
  }

  /// Deserializes a study from JSON Lines form.
  ///
  /// Arbitrary whitespace is tolerated, so the input need not be in
  /// strict JSON Lines form.
  pub fn from_string(lines: &str) -> Result<Self> {
    Self::from_actions(
      serde_json::Deserializer::from_str(lines)
        .into_iter::<serde_json::Value>()
        .collect::<serde_json::Result<Vec<_>>>()
        .context("Failed to parse action")?,
    )
  }

  /// Deserializes a study from JSON Lines form.
  ///
  /// Arbitrary whitespace is tolerated, so the input need not be in
  /// strict JSON Lines form.
  pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
    let path = path.as_ref();
    let study = fs::read_to_string(path)
      .with_context(|| format!("Error reading file {:?}", path))?;
    let study = Self::from_string(&study).with_context(|| {
      format!("Error parsing study from file {:?}", path)
    })?;
    Ok(study)
  }

  /// Validates this study.
  pub fn validate(self) -> Result<Study> {
    let mut study = Study::new();
    study.merge(self)?;
    Ok(study)
  }
}

/// A validated study.
///
/// Modifications to the study are immediately checked for validity and
/// rejected if they would cause the study to become invalid.
/// This means the study is always in a valid state.
/// When an existing study is parsed, it is reconstructed from the
/// bottom up to ensure that it is valid.
#[derive(Clone, Default)]
pub struct Study {
  /// All actions in the study.
  actions: HashMap<ActionHash, Action>,

  /// A topological ordering of the actions.
  order: Vec<ActionHash>,

  /// Signature public keys of all parties who have ever been invited to
  /// the study, plus the study creator.
  invited_parties: HashSet<SigPublicKey>,

  /// Full public keys of all parties who have ever accepted an invite
  /// to the study, plus the study creator.
  joined_parties: HashMap<SigPublicKey, Arc<PublicKey>>,

  create_study: Option<ActionHash>,

  /// Editing timelines of all schemas in the study history.
  ///
  /// Each schema has its own editing timeline.
  /// Each timeline is a linear chain that starts with an add_schema
  /// action and is followed by a sequence of add_schema, edit_schema,
  /// and remove_schema actions with the following constraints:
  ///
  /// * Adds can follow removes.
  /// * Removes can follow adds or edits.
  /// * Edits can follow adds or edits.
  schema_timelines: HashMap<String, Vec<ActionHash>>,

  /// The remove_schema actions that have been used by renames.
  schema_renames: HashSet<ActionHash>,

  /// Currently active schemas.
  pub(crate) schemas: HashMap<String, Schema>,

  /// Invitation timelines of all parties in the study history.
  ///
  /// Each party has its own invitation timeline.
  /// Each timeline is a linear chain that starts with an invite_party
  /// action and is followed by a sequence of invite_party,
  /// uninvite_party, accept_invite, reject_invite, remove_party, and
  /// leave_study actions with the following constraints:
  ///
  /// * Invites can follow uninvites, rejects, removes, and leaves.
  /// * Uninvites can follow invites.
  /// * Accepts can follow invites.
  /// * Rejects can follow invites.
  /// * Removes can follow accepts.
  /// * Leaves can follow accepts.
  party_timelines: HashMap<SigPublicKey, Vec<ActionHash>>,

  /// Editing timelines of all aliases ever defined in the study.
  ///
  /// Each alias has its own editing timeline.
  /// Each timeline is a linear chain that starts with an add_alias
  /// action and is followed by a sequence of add_alias, edit_alias,
  /// and remove_alias actions with the following constraints:
  ///
  /// * Adds can follow removes.
  /// * Edits can follow adds or edits.
  /// * Removes can follow adds or edits.
  alias_timelines: HashMap<String, Vec<ActionHash>>,

  /// The remove_alias actions that have been used by renames.
  alias_renames: HashSet<ActionHash>,

  /// Currently active aliases.
  pub(crate) aliases: HashMap<String, SigPublicKey>,

  /// Reverse map of [`aliases`](Self::aliases).
  ///
  /// Parties with no active aliases are not present in the map.
  /// In other words, each [`BTreeSet`] is always nonempty.
  pub(crate) aliases_r: HashMap<SigPublicKey, BTreeSet<String>>,

  /// Editing timelines of all sharings ever defined in the study.
  ///
  /// Each sharing has its own editing timeline.
  /// Each timeline is a linear chain that starts with an add_sharing
  /// action and is followed by a sequence of add_sharing, edit_sharing,
  /// and remove_sharing actions with the following constraints:
  ///
  /// * Adds can follow removes.
  /// * Removes can follow adds or edits.
  /// * Edits can follow adds or edits.
  sharing_timelines: HashMap<String, Vec<ActionHash>>,

  /// The remove_sharing actions that have been used by renames.
  sharing_renames: HashSet<ActionHash>,

  /// Currently active sharings.
  pub(crate) sharings: HashMap<String, Sharing>,

  /// Editing timelines of all input definitions in the study.
  ///
  /// Each input definition has its own editing timeline.
  /// Each timeline is a linear chain of
  /// [`DefineInput`](crate::study::actions::DefineInput)
  /// actions.
  ///
  /// The timelines are looked up by
  /// `(sharing_action, party_action)`.
  /// `sharing_action`
  /// is the initial parent of the timeline and is either an
  /// [`AddSharing`](crate::study::actions::AddSharing)
  /// or
  /// [`EditSharing`](crate::study::actions::EditSharing)
  /// action.
  /// `party_action`
  /// is one of the initial parent's
  /// `input_parties`
  /// entries, indicating which party is defining their input.
  input_timelines: HashMap<(ActionHash, ActionHash), Vec<ActionHash>>,

  /// Activity timelines of all share transports in the study.
  ///
  /// Each transport has its own activity timeline.
  /// Each timeline is a linear chain that starts with an
  /// [`AddDownload`](crate::study::actions::AddDownload)
  /// or
  /// [`AddUpload`](crate::study::actions::AddUpload)
  /// action and is followed by a sequence of
  /// [`UploadSucceeded`](crate::study::actions::UploadSucceeded),
  /// [`UploadFailed`](crate::study::actions::UploadFailed),
  /// [`DownloadSucceeded`](crate::study::actions::DownloadSucceeded),
  /// and
  /// [`DownloadFailed`](crate::study::actions::DownloadFailed)
  /// actions with the following constraints:
  ///
  /// * [`UploadSucceeded`](crate::study::actions::UploadSucceeded)
  ///   can follow
  ///   [`AddDownload`](crate::study::actions::AddDownload)
  ///   or
  ///   [`AddUpload`](crate::study::actions::AddUpload).
  ///
  /// * [`UploadFailed`](crate::study::actions::UploadFailed)
  ///   can follow
  ///   [`AddDownload`](crate::study::actions::AddDownload),
  ///   [`AddUpload`](crate::study::actions::AddUpload),
  ///   or
  ///   [`UploadSucceeded`](crate::study::actions::UploadSucceeded).
  ///
  /// * [`DownloadSucceeded`](crate::study::actions::DownloadSucceeded)
  ///   can follow
  ///   [`UploadSucceeded`](crate::study::actions::UploadSucceeded).
  ///
  /// * [`DownloadFailed`](crate::study::actions::DownloadFailed)
  ///   can follow
  ///   [`UploadSucceeded`](crate::study::actions::UploadSucceeded)
  ///   or
  ///   [`DownloadSucceeded`](crate::study::actions::DownloadSucceeded).
  ///
  /// The timelines are looked up by
  /// `(define_input_action, output_party_pk)`.
  /// `define_input_action`
  /// is the initial parent of each timeline and is always a
  /// [`DefineInput`](crate::study::actions::DefineInput)
  /// action.
  /// `output_party_pk`
  /// is the
  /// [`SigPublicKey`](crate::keys::SigPublicKey)
  /// of the output party receiving the share.
  ///
  /// Each lookup maps to one or more timelines, where each timeline
  /// tracks one transport of the share.
  /// One lookup would have multiple timelines if the input party and
  /// the output party collectively provide multiple ways to transport
  /// the share.
  pub(crate) transport_timelines:
    HashMap<(ActionHash, SigPublicKey), Vec<Vec<ActionHash>>>,
}

impl Study {
  /// Creates an empty study.
  pub fn new() -> Self {
    Self::default()
  }

  /// Deserializes a study from JSON Lines form.
  ///
  /// Arbitrary whitespace is tolerated, so the input need not be in
  /// strict JSON Lines form.
  #[expect(dead_code, reason = "Completes the study I/O API")]
  pub fn from_reader<R: Read>(reader: R) -> Result<Self> {
    UnvalidatedStudy::from_reader(reader)?.validate()
  }

  /// Deserializes a study from JSON Lines form.
  ///
  /// Arbitrary whitespace is tolerated, so the input need not be in
  /// strict JSON Lines form.
  #[expect(dead_code, reason = "Completes the study I/O API")]
  pub fn from_string(lines: &str) -> Result<Self> {
    UnvalidatedStudy::from_string(lines)?.validate()
  }

  /// Deserializes a study from JSON Lines form.
  ///
  /// Arbitrary whitespace is tolerated, so the input need not be in
  /// strict JSON Lines form.
  pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
    let path = path.as_ref();
    UnvalidatedStudy::from_file(path)?.validate()
  }

  /// Looks up an action, allowing it to not exist.
  pub fn try_get_action(&self, hash: &ActionHash) -> Option<&Action> {
    self.actions.get(hash)
  }

  /// Looks up an action, soft-expecting it to exist.
  pub fn get_action(&self, hash: &ActionHash) -> Result<&Action> {
    if let Some(action) = self.try_get_action(hash) {
      return Ok(action);
    }
    let e = anyhow!("Study is missing action {hash:?}");
    Err(e)
  }

  /// Looks up an action, hard-expecting it to exist.
  fn expect_action(&self, hash: &ActionHash) -> &Action {
    self.get_action(hash).unwrap()
  }

  /// Looks up the create_study action, hard-expecting it to exist.
  fn expect_create_study(&self) -> &Action {
    let x = self.create_study;
    let x = x.expect("study.create_study is unexpectedly empty");
    self.expect_action(&x)
  }

  /// Looks up the create_study action, soft-expecting it to exist.
  fn get_create_study(&self) -> Result<&Action> {
    let x = self.create_study;
    let x = x.ok_or_else(|| anyhow!("Study is empty"));
    let x = x.context(SdspError::ActionCannotBeAdded);
    let x = self.expect_action(&x?);
    Ok(x)
  }

  /// Looks up a schema timeline tip, allowing it to not exist.
  fn try_get_schema_tip(&self, name: &str) -> Option<ActionHash> {
    if let Some(timeline) = self.schema_timelines.get(name) {
      let x = timeline.last();
      let x = x.expect("A schema timeline should never be empty");
      return Some(*x);
    }
    None
  }

  /// Looks up a schema timeline tip, soft-expecting it to exist.
  fn get_schema_tip(&self, name: &str) -> Result<ActionHash> {
    if let Some(hash) = self.try_get_schema_tip(name) {
      return Ok(hash);
    }
    let e = anyhow!("Schema {name:?} does not exist");
    Err(e).context(SdspError::ActionCannotBeAdded)
  }

  /// Looks up a schema timeline tip, soft-expecting it to be live.
  pub fn get_live_schema_tip(&self, name: &str) -> Result<ActionHash> {
    let tip = self.get_schema_tip(name)?;
    match &self.expect_action(&tip).data {
      ActionData::AddSchema(_) | ActionData::EditSchema(_) => Ok(tip),
      ActionData::RemoveSchema(_) => {
        let e = anyhow!("Schema {name:?} has been removed");
        Err(e).context(SdspError::ActionCannotBeAdded)
      }
      _ => unreachable!("Unexpected action type in schema timeline"),
    }
  }

  /// Looks up a sharing timeline tip, allowing it to not exist.
  pub fn try_get_sharing_tip(&self, name: &str) -> Option<ActionHash> {
    if let Some(timeline) = self.sharing_timelines.get(name) {
      let x = timeline.last();
      let x = x.expect("A sharing timeline should never be empty");
      return Some(*x);
    }
    None
  }

  /// Looks up a sharing timeline tip, soft-expecting it to exist.
  pub fn get_sharing_tip(&self, name: &str) -> Result<ActionHash> {
    if let Some(hash) = self.try_get_sharing_tip(name) {
      return Ok(hash);
    }
    let e = anyhow!("Sharing {name:?} does not exist");
    Err(e).context(SdspError::ActionCannotBeAdded)
  }

  /// Looks up an input timeline tip, allowing it to not exist.
  pub fn try_get_input_tip(
    &self,
    sharing: ActionHash,
    party: ActionHash,
  ) -> Option<ActionHash> {
    self.input_timelines.get(&(sharing, party)).map(|xs| {
      *xs.last().expect("An input timeline should never be empty")
    })
  }

  /// Looks up an alias timeline tip, allowing it to not exist.
  fn try_get_alias_tip(&self, alias: &str) -> Option<ActionHash> {
    if let Some(timeline) = self.alias_timelines.get(alias) {
      let x = timeline.last();
      let x = x.expect("An alias timeline should never be empty");
      return Some(*x);
    }
    None
  }

  /// Looks up an alias timeline tip, soft-expecting it to exist.
  fn get_alias_tip(&self, alias: &str) -> Result<ActionHash> {
    if let Some(hash) = self.try_get_alias_tip(alias) {
      return Ok(hash);
    }
    let e = anyhow!("Alias {alias:?} does not exist");
    Err(e).context(SdspError::ActionCannotBeAdded)
  }

  /// Looks up a party timeline tip, allowing it to not exist.
  fn try_get_party_tip(
    &self,
    party: &SigPublicKey,
  ) -> Option<ActionHash> {
    if let Some(timeline) = self.party_timelines.get(party) {
      let x = timeline.last();
      let x = x.expect("A party timeline should never be empty");
      return Some(*x);
    }
    None
  }

  /// Looks up a party timeline tip, soft-expecting it to exist.
  fn get_party_tip(&self, party: &SigPublicKey) -> Result<ActionHash> {
    if let Some(hash) = self.try_get_party_tip(party) {
      return Ok(hash);
    }
    if let Some(hash) = self.create_study
      && *party == self.expect_action(&hash).author
    {
      let e = anyhow!("The study creator is not invitable");
      return Err(e).context(SdspError::ActionCannotBeAdded);
    }
    let e = anyhow!("Party {party} has not been invited");
    Err(e).context(SdspError::ActionCannotBeAdded)
  }

  /// Looks up a party's public key, allowing it to not exist.
  pub fn try_get_public_key(
    &self,
    party: &SigPublicKey,
  ) -> Option<&Arc<PublicKey>> {
    self.joined_parties.get(party)
  }

  /// Looks up a party's public key, soft-expecting it to exist.
  pub fn get_public_key(
    &self,
    party: &SigPublicKey,
  ) -> Result<&Arc<PublicKey>> {
    if let Some(pk) = self.try_get_public_key(party) {
      return Ok(pk);
    }
    let e = anyhow!("Party {party} has not accepted their invite");
    Err(e)
  }

  /// Looks up the current action that identifies a party for a sharing,
  /// soft-expecting it to exist.
  ///
  /// This is either the `CreateStudy` action (for the study creator),
  /// or an `InviteParty` action (for anyone else).
  /// If the party has accepted their invite, the `InviteParty` parent
  /// is returned.
  pub fn get_sharing_party_tip(
    &self,
    party: &SigPublicKey,
  ) -> Result<ActionHash> {
    if let Some(hash) = self.create_study
      && *party == self.expect_action(&hash).author
    {
      return Ok(hash);
    }
    let tip = self.get_party_tip(party)?;
    match &self.expect_action(&tip).data {
      ActionData::InviteParty(_) => Ok(tip),
      ActionData::AcceptInvite(a) => Ok(a.parent),
      _ => {
        let e =
          anyhow!("Party {party} is not currently invited or joined");
        Err(e).context(SdspError::ActionCannotBeAdded)
      }
    }
  }

  /// Adds an action to the study.
  ///
  /// If the action conflicts with the study, or if any other error
  /// occurs, the study remains unchanged.
  fn add(&mut self, action: Action) -> Result<()> {
    let hash = action.hash();
    if self.actions.contains_key(&hash) {
      return Ok(());
    }
    for parent in action.parents() {
      anyhow::ensure!(
        self.actions.contains_key(&parent),
        "Action has unknown parents"
      );
    }
    action.validate_onto_study(self)?;
    self.invited_parties.insert(action.author.clone());
    self.actions.insert(hash, action);
    self.order.push(hash);
    Ok(())
  }

  pub fn create_study(&mut self, sk: &SecretKey) -> Result<()> {
    let pk = sk.pk().clone();
    let version = crate::BUILD_VERSION.to_string();
    self.add(Action::new(
      sk,
      ActionData::CreateStudy(CreateStudy { pk, version }),
    )?)
  }

  pub fn add_schema(
    &mut self,
    sk: &SecretKey,
    schema: Schema,
  ) -> Result<()> {
    let parent = match self.try_get_schema_tip(schema.name()) {
      Some(hash) => hash,
      None => self.get_create_study()?.hash(),
    };
    self.add(Action::new(
      sk,
      ActionData::AddSchema(AddSchema {
        parent,
        rename: None,
        schema,
      }),
    )?)
  }

  pub fn edit_schema(
    &mut self,
    sk: &SecretKey,
    schema: Schema,
  ) -> Result<()> {
    let parent = self.get_schema_tip(schema.name())?;
    self.add(Action::new(
      sk,
      ActionData::EditSchema(EditSchema { parent, schema }),
    )?)
  }

  pub fn remove_schema(
    &mut self,
    sk: &SecretKey,
    name: String,
  ) -> Result<()> {
    let parent = self.get_schema_tip(&name)?;
    self.add(Action::new(
      sk,
      ActionData::RemoveSchema(RemoveSchema { parent, name }),
    )?)
  }

  pub fn rename_schema(
    &mut self,
    sk: &SecretKey,
    old_name: String,
    new_name: String,
  ) -> Result<()> {
    if new_name == old_name {
      let e = anyhow!("A new schema name must be different");
      return Err(e).context(SdspError::ActionCannotBeAdded);
    }
    let mut new_self = self.clone();
    new_self.remove_schema(sk, old_name)?;
    let remove = *new_self.order.last().unwrap();
    let remove = new_self.expect_action(&remove);
    let schema = match &remove.data {
      ActionData::RemoveSchema(r) => r.parent,
      _ => unreachable!(),
    };
    let schema = self.expect_action(&schema);
    let schema = match &schema.data {
      ActionData::AddSchema(x) => &x.schema,
      ActionData::EditSchema(x) => &x.schema,
      _ => unreachable!(),
    };
    let schema = schema.clone().with_name(&new_name);
    let parent = self
      .try_get_schema_tip(&new_name)
      .unwrap_or_else(|| self.expect_create_study().hash());
    new_self.add(Action::new(
      sk,
      ActionData::AddSchema(AddSchema {
        parent,
        rename: Some(remove.hash()),
        schema,
      }),
    )?)?;
    *self = new_self;
    Ok(())
  }

  pub fn add_sharing(
    &mut self,
    sk: &SecretKey,
    sharing: Sharing,
  ) -> Result<()> {
    let parent = match self.try_get_sharing_tip(&sharing.name) {
      Some(hash) => hash,
      None => self.get_create_study()?.hash(),
    };
    self.add(Action::new(
      sk,
      ActionData::AddSharing(AddSharing {
        parent,
        rename: None,
        sharing,
      }),
    )?)
  }

  pub fn edit_sharing(
    &mut self,
    sk: &SecretKey,
    sharing: Sharing,
  ) -> Result<()> {
    let parent = self.get_sharing_tip(&sharing.name)?;
    self.add(Action::new(
      sk,
      ActionData::EditSharing(EditSharing { parent, sharing }),
    )?)
  }

  pub fn remove_sharing(
    &mut self,
    sk: &SecretKey,
    name: String,
  ) -> Result<()> {
    let parent = self.get_sharing_tip(&name)?;
    self.add(Action::new(
      sk,
      ActionData::RemoveSharing(RemoveSharing { parent, name }),
    )?)
  }

  pub fn rename_sharing(
    &mut self,
    sk: &SecretKey,
    old_name: String,
    new_name: String,
  ) -> Result<()> {
    if new_name == old_name {
      let e = anyhow!("A new sharing name must be different");
      return Err(e).context(SdspError::ActionCannotBeAdded);
    }
    let mut new_self = self.clone();
    new_self.remove_sharing(sk, old_name)?;
    let remove = *new_self.order.last().unwrap();
    let remove = new_self.expect_action(&remove);
    let sharing = match &remove.data {
      ActionData::RemoveSharing(r) => r.parent,
      _ => unreachable!(),
    };
    let sharing = self.expect_action(&sharing);
    let sharing = match &sharing.data {
      ActionData::AddSharing(x) => &x.sharing,
      ActionData::EditSharing(x) => &x.sharing,
      _ => unreachable!(),
    };
    let sharing = sharing.clone().with_name(&new_name);
    let parent = self
      .try_get_sharing_tip(&new_name)
      .unwrap_or_else(|| self.expect_create_study().hash());
    new_self.add(Action::new(
      sk,
      ActionData::AddSharing(AddSharing {
        parent,
        rename: Some(remove.hash()),
        sharing,
      }),
    )?)?;
    *self = new_self;
    Ok(())
  }

  pub fn invite_party(
    &mut self,
    sk: &SecretKey,
    party: SigPublicKey,
  ) -> Result<()> {
    let parent = match self.try_get_party_tip(&party) {
      Some(hash) => hash,
      None => self.get_create_study()?.hash(),
    };
    self.add(Action::new(
      sk,
      ActionData::InviteParty(InviteParty { parent, party }),
    )?)
  }

  pub fn uninvite_party(
    &mut self,
    sk: &SecretKey,
    party: SigPublicKey,
  ) -> Result<()> {
    let parent = self.get_party_tip(&party)?;
    self.add(Action::new(
      sk,
      ActionData::UninviteParty(UninviteParty { parent, party }),
    )?)
  }

  pub fn remove_party(
    &mut self,
    sk: &SecretKey,
    party: SigPublicKey,
  ) -> Result<()> {
    let parent = self.get_party_tip(&party)?;
    self.add(Action::new(
      sk,
      ActionData::RemoveParty(RemoveParty { parent, party }),
    )?)
  }

  pub fn accept_invite(&mut self, sk: &SecretKey) -> Result<()> {
    let parent = self.get_party_tip(sk.sig_pk())?;
    let pk = sk.pk().clone();
    self.add(Action::new(
      sk,
      ActionData::AcceptInvite(AcceptInvite { parent, pk }),
    )?)
  }

  pub fn reject_invite(&mut self, sk: &SecretKey) -> Result<()> {
    let parent = self.get_party_tip(sk.sig_pk())?;
    self.add(Action::new(
      sk,
      ActionData::RejectInvite(RejectInvite { parent }),
    )?)
  }

  pub fn leave_study(&mut self, sk: &SecretKey) -> Result<()> {
    let parent = self.get_party_tip(sk.sig_pk())?;
    self.add(Action::new(
      sk,
      ActionData::LeaveStudy(LeaveStudy { parent }),
    )?)
  }

  pub fn add_alias(
    &mut self,
    sk: &SecretKey,
    alias: String,
    party: SigPublicKey,
  ) -> Result<()> {
    let parent = match self.try_get_alias_tip(&alias) {
      Some(hash) => hash,
      None => self.get_create_study()?.hash(),
    };
    self.add(Action::new(
      sk,
      ActionData::AddAlias(AddAlias {
        parent,
        rename: None,
        alias,
        party,
      }),
    )?)
  }

  pub fn edit_alias(
    &mut self,
    sk: &SecretKey,
    alias: String,
    party: SigPublicKey,
  ) -> Result<()> {
    let parent = self.get_alias_tip(&alias)?;
    self.add(Action::new(
      sk,
      ActionData::EditAlias(EditAlias {
        parent,
        alias,
        party,
      }),
    )?)
  }

  pub fn remove_alias(
    &mut self,
    sk: &SecretKey,
    alias: String,
  ) -> Result<()> {
    let parent = self.get_alias_tip(&alias)?;
    self.add(Action::new(
      sk,
      ActionData::RemoveAlias(RemoveAlias { parent, alias }),
    )?)
  }

  pub fn rename_alias(
    &mut self,
    sk: &SecretKey,
    old_alias: String,
    new_alias: String,
  ) -> Result<()> {
    if new_alias == old_alias {
      let e = anyhow!("A new alias must be different");
      return Err(e).context(SdspError::ActionCannotBeAdded);
    }
    let mut new_self = self.clone();
    new_self.remove_alias(sk, old_alias)?;
    let remove = *new_self.order.last().unwrap();
    let remove = new_self.expect_action(&remove);
    let alias = match &remove.data {
      ActionData::RemoveAlias(r) => r.parent,
      _ => unreachable!(),
    };
    let alias = self.expect_action(&alias);
    let party = match &alias.data {
      ActionData::AddAlias(x) => x.party.clone(),
      ActionData::EditAlias(x) => x.party.clone(),
      _ => unreachable!(),
    };
    let parent = self
      .try_get_alias_tip(&new_alias)
      .unwrap_or_else(|| self.expect_create_study().hash());
    new_self.add(Action::new(
      sk,
      ActionData::AddAlias(AddAlias {
        parent,
        rename: Some(remove.hash()),
        alias: new_alias,
        party,
      }),
    )?)?;
    *self = new_self;
    Ok(())
  }

  /// Merges another study into this one.
  pub fn merge(&mut self, other: UnvalidatedStudy) -> Result<()> {
    let mut new_self = self.clone();
    let mut deferred: Vec<Action> = Vec::new();
    for action in other.actions {
      let action = action.validate()?;
      let exists = |a| new_self.actions.contains_key(a);
      if action.parents().iter().all(exists) {
        new_self.add(action)?;
      } else {
        deferred.push(action);
      }
    }
    // Kahn's algorithm.
    while !deferred.is_empty() {
      let deferred_len = deferred.len();
      let mut new_deferred = Vec::new();
      for action in deferred {
        let exists = |a| new_self.actions.contains_key(a);
        if action.parents().iter().all(exists) {
          new_self.add(action)?;
        } else {
          new_deferred.push(action);
        }
      }
      if new_deferred.len() == deferred_len {
        let e = anyhow!("Study has orphan actions");
        return Err(e).context(SdspError::StudyIsCorrupt);
      }
      deferred = new_deferred;
    }
    *self = new_self;
    Ok(())
  }

  pub fn define_input(
    &mut self,
    sk: &SecretKey,
    sharing_name: &str,
    input_party_data: InputPartyData,
    share_ciphertext_size: DataSize,
    rng: &mut Rng,
  ) -> Result<()> {
    let sharing_action = self.get_sharing_tip(sharing_name)?;
    let sharing = match &self.expect_action(&sharing_action).data {
      ActionData::AddSharing(x) => &x.sharing,
      ActionData::EditSharing(x) => &x.sharing,
      ActionData::RemoveSharing(_) => {
        let e = anyhow!("Sharing {sharing_name:?} has been removed");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      _ => unreachable!("Unexpected action type in sharing timeline"),
    };
    let cache = sharing.cache.get().unwrap();
    let Some(party_action) = cache.input_party_keys.get(sk.sig_pk())
    else {
      let e = anyhow!(
        "Author is not an input party of sharing {sharing_name:?}"
      );
      return Err(e).context(SdspError::ActionCannotBeAdded);
    };
    let party_action = *party_action;
    let plaintext = OutputPartyData {
      share_ciphertext_size,
    };
    let mut output_party_data = BTreeMap::new();
    for sig_pk in cache.output_party_keys.keys() {
      let pk = self.get_public_key(sig_pk)?;
      let ct = InlineCiphertext::encrypt(pk, &plaintext, rng)?;
      output_party_data.insert(sig_pk.clone(), ct);
    }
    let parent = self
      .try_get_input_tip(sharing_action, party_action)
      .unwrap_or(sharing_action);
    let input_party_data =
      InlineCiphertext::encrypt(sk.pk(), &input_party_data, rng)?;
    self.add(Action::new(
      sk,
      ActionData::DefineInput(DefineInput {
        parent,
        input_party_data,
        output_party_data,
        cache: Default::default(),
      }),
    )?)
  }

  pub fn add_download(
    &mut self,
    sk: &SecretKey,
    sharing_name: String,
    output_party: SigPublicKey,
    transport: Transport,
    rng: &mut Rng,
  ) -> Result<()> {
    let sharing_action = self.get_sharing_tip(&sharing_name)?;
    let sharing = match &self.expect_action(&sharing_action).data {
      ActionData::AddSharing(x) => &x.sharing,
      ActionData::EditSharing(x) => &x.sharing,
      ActionData::RemoveSharing(_) => {
        let e = anyhow!("Sharing {sharing_name:?} has been removed");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      _ => unreachable!("Unexpected action type in sharing timeline"),
    };
    let cache = sharing.cache.get().unwrap();
    let Some(party_action) = cache.input_party_keys.get(sk.sig_pk())
    else {
      let e = anyhow!(
        "Author is not an input party of sharing {sharing_name:?}"
      );
      return Err(e).context(SdspError::ActionCannotBeAdded);
    };
    let party_action = *party_action;
    if !cache.output_party_keys.contains_key(&output_party) {
      let e =
        anyhow!("Not an output party of sharing {sharing_name:?}");
      return Err(e).context(SdspError::ActionCannotBeAdded);
    }
    let output_party_pk = self.get_public_key(&output_party)?.clone();
    let Some(parent) =
      self.try_get_input_tip(sharing_action, party_action)
    else {
      let e =
        anyhow!("No define_input exists for sharing {sharing_name:?}");
      return Err(e).context(SdspError::ActionCannotBeAdded);
    };
    let input_party_transport =
      InlineCiphertext::encrypt(sk.pk(), &transport, rng)?;
    let output_party_transport =
      InlineCiphertext::encrypt(&output_party_pk, &transport, rng)?;
    self.add(Action::new(
      sk,
      ActionData::AddDownload(AddDownload {
        parent,
        output_party,
        input_party_transport,
        output_party_transport,
        cache: Default::default(),
      }),
    )?)
  }

  pub fn add_upload(
    &mut self,
    sk: &SecretKey,
    sharing_name: String,
    input_party: SigPublicKey,
    transport: Transport,
    rng: &mut Rng,
  ) -> Result<()> {
    let sharing_action = self.get_sharing_tip(&sharing_name)?;
    let sharing = match &self.expect_action(&sharing_action).data {
      ActionData::AddSharing(x) => &x.sharing,
      ActionData::EditSharing(x) => &x.sharing,
      ActionData::RemoveSharing(_) => {
        let e = anyhow!("Sharing {sharing_name:?} has been removed");
        return Err(e).context(SdspError::ActionCannotBeAdded);
      }
      _ => unreachable!("Unexpected action type in sharing timeline"),
    };
    let cache = sharing.cache.get().unwrap();
    if !cache.output_party_keys.contains_key(sk.sig_pk()) {
      let e = anyhow!(
        "Author is not an output party of sharing {sharing_name:?}"
      );
      return Err(e).context(SdspError::ActionCannotBeAdded);
    }
    let Some(input_party_action) =
      cache.input_party_keys.get(&input_party)
    else {
      let e = anyhow!("Not an input party of sharing {sharing_name:?}");
      return Err(e).context(SdspError::ActionCannotBeAdded);
    };
    let input_party_action = *input_party_action;
    let input_party_pk = self.get_public_key(&input_party)?.clone();
    let Some(parent) =
      self.try_get_input_tip(sharing_action, input_party_action)
    else {
      let e =
        anyhow!("No define_input exists for sharing {sharing_name:?}");
      return Err(e).context(SdspError::ActionCannotBeAdded);
    };
    let input_party_transport =
      InlineCiphertext::encrypt(&input_party_pk, &transport, rng)?;
    let output_party_transport =
      InlineCiphertext::encrypt(sk.pk(), &transport, rng)?;
    self.add(Action::new(
      sk,
      ActionData::AddUpload(AddUpload {
        parent,
        input_party_transport,
        output_party_transport,
        cache: Default::default(),
      }),
    )?)
  }

  pub fn upload_succeeded(
    &mut self,
    sk: &SecretKey,
    parent: ActionHash,
    share_ciphertext: DetachedCiphertext,
  ) -> Result<()> {
    self.add(Action::new(
      sk,
      ActionData::UploadSucceeded(UploadSucceeded {
        parent,
        share_ciphertext,
        cache: Default::default(),
      }),
    )?)
  }

  #[expect(dead_code, reason = "Completes the study action API")]
  pub fn upload_failed(
    &mut self,
    sk: &SecretKey,
    parent: ActionHash,
  ) -> Result<()> {
    self.add(Action::new(
      sk,
      ActionData::UploadFailed(UploadFailed {
        parent,
        cache: Default::default(),
      }),
    )?)
  }

  pub fn download_succeeded(
    &mut self,
    sk: &SecretKey,
    parent: ActionHash,
  ) -> Result<()> {
    self.add(Action::new(
      sk,
      ActionData::DownloadSucceeded(DownloadSucceeded {
        parent,
        cache: Default::default(),
      }),
    )?)
  }

  pub fn download_failed(
    &mut self,
    sk: &SecretKey,
    parent: ActionHash,
  ) -> Result<()> {
    self.add(Action::new(
      sk,
      ActionData::DownloadFailed(DownloadFailed {
        parent,
        cache: Default::default(),
      }),
    )?)
  }

  /// Serializes the study to JSON Lines form.
  ///
  /// An empty study produces no output.
  /// A nonempty study will include a trailing newline.
  #[expect(dead_code, reason = "Completes the study I/O API")]
  pub fn to_writer<W: Write>(&self, mut writer: W) -> Result<()> {
    for hash in &self.order {
      serde_json::to_writer(&mut writer, &self.actions[hash])
        .context("Error serializing study")?;
      writer.write_all(b"\n")?;
    }
    Ok(())
  }

  /// Serializes the study to JSON Lines form.
  ///
  /// An empty study produces no output.
  /// A nonempty study will include a trailing newline.
  pub fn to_string(&self) -> Result<String> {
    let mut lines = String::new();
    for hash in &self.order {
      lines.push_str(
        &serde_json::to_string(&self.actions[hash])
          .context("Error serializing study")?,
      );
      lines.push('\n');
    }
    Ok(lines)
  }

  /// Serializes the study to JSON Lines form.
  ///
  /// An empty study produces no output.
  /// A nonempty study will include a trailing newline.
  pub fn to_file(&self, path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    let content = self.to_string()?;
    write_file(path, content, None)?;
    Ok(())
  }
}
