//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

pub mod accept_invite;
pub mod add_alias;
pub mod add_download;
pub mod add_schema;
pub mod add_sharing;
pub mod add_upload;
pub mod change_password;
pub mod create_study;
pub mod define_input;
pub mod edit_alias;
pub mod edit_schema;
pub mod edit_sharing;
pub mod generate_key;
pub mod get_public_key;
pub mod invite_party;
pub mod leave_study;
pub mod merge_study;
pub mod receive_shares;
pub mod reject_invite;
pub mod remove_alias;
pub mod remove_party;
pub mod remove_schema;
pub mod remove_sharing;
pub mod rename_alias;
pub mod rename_schema;
pub mod rename_sharing;
pub mod send_shares;
pub mod uninvite_party;
pub mod validate_csv;

use std::path::Path;

use anyhow::{Result, anyhow};
use clap::{Parser, Subcommand};
use enum_dispatch::enum_dispatch;

use crate::{
  keys::{PublicKey, SigPublicKey},
  study::Study,
};

#[enum_dispatch]
pub trait Main {
  fn main(self) -> Result<()>;
}

pub fn resolve_party(
  study: &Study,
  party: &str,
) -> Result<SigPublicKey> {
  if Path::new(party).is_file()
    && let Ok(pk) = PublicKey::from_file(party)
  {
    return Ok(pk.sig_pk().clone());
  }
  if let Some(pk) = study.aliases.get(party) {
    return Ok(pk.clone());
  }
  let e = anyhow!("Invalid party public key file or alias: {party:?}");
  Err(e)
}

#[derive(Parser)]
#[command(
  about = "Secure Data Statistics Platform (SDSP) CLI",
  version
)]
pub struct Cli {
  #[command(subcommand)]
  pub command: Command,
}

#[enum_dispatch(Main)]
#[derive(Subcommand)]
pub enum Command {
  /// Generates a key
  GenerateKey(generate_key::Args),

  /// Gets the public key of a secret key
  GetPublicKey(get_public_key::Args),

  /// Changes the password of a secret key
  ChangePassword(change_password::Args),

  /// Creates a new study
  CreateStudy(create_study::Args),

  /// Merges changes from another copy of a study
  MergeStudy(merge_study::Args),

  /// Adds a schema to a study
  AddSchema(add_schema::Args),

  /// Edits a schema in a study
  EditSchema(edit_schema::Args),

  /// Renames a schema in a study
  RenameSchema(rename_schema::Args),

  /// Removes a schema from a study
  RemoveSchema(remove_schema::Args),

  /// Validates a CSV file against a schema in a study
  ValidateCsv(validate_csv::Args),

  /// Invites a party to a study
  InviteParty(invite_party::Args),

  /// Uninvites a party from a study
  UninviteParty(uninvite_party::Args),

  /// Accepts an invite to a study
  AcceptInvite(accept_invite::Args),

  /// Rejects an invite to a study
  RejectInvite(reject_invite::Args),

  /// Removes a party from a study
  RemoveParty(remove_party::Args),

  /// Voluntarily leaves a study as a party
  LeaveStudy(leave_study::Args),

  /// Adds a party alias to a study
  AddAlias(add_alias::Args),

  /// Edits a party alias in a study
  EditAlias(edit_alias::Args),

  /// Renames a party alias in a study
  RenameAlias(rename_alias::Args),

  /// Removes a party alias from a study
  RemoveAlias(remove_alias::Args),

  /// Adds a sharing to a study
  AddSharing(add_sharing::Args),

  /// Edits a sharing in a study
  EditSharing(edit_sharing::Args),

  /// Renames a sharing in a study
  RenameSharing(rename_sharing::Args),

  /// Removes a sharing from a study
  RemoveSharing(remove_sharing::Args),

  /// Defines an input for a sharing in a study
  DefineInput(define_input::Args),

  /// Adds a download for a sharing in a study
  AddDownload(add_download::Args),

  /// Adds an upload for a sharing in a study
  AddUpload(add_upload::Args),

  /// Sends shares for a sharing in a study
  SendShares(send_shares::Args),

  /// Receives shares for a sharing in a study
  ReceiveShares(receive_shares::Args),
}

pub fn main() -> Result<()> {
  Cli::parse().command.main()
}
