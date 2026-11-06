//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::path::PathBuf;

use anyhow::Result;

use super::add_sharing::resolve_parties;
use crate::{
  cli::Main,
  keys::SecretKey,
  sharing::{Sharing, SharingCli},
  study::Study,
  util::{SDSP_SK_PASSWORD, read_json5_file},
};

#[derive(clap::Args)]
pub struct Args {
  /// File to read secret key password from
  #[arg(long)]
  password_file: Option<PathBuf>,

  /// Expect the secret key to have no password
  #[arg(long, conflicts_with = "password_file")]
  no_password: bool,

  /// Study file to update
  study_file: PathBuf,

  /// File to read secret key from
  sk_file: PathBuf,

  /// Edited sharing file
  sharing_file: PathBuf,
}

impl Main for Args {
  fn main(self) -> Result<()> {
    let mut study = Study::from_file(&self.study_file)?;
    let sk = SecretKey::from_cli(
      self.sk_file,
      self.password_file,
      self.no_password,
      SDSP_SK_PASSWORD,
    )?;
    let sharing: SharingCli = read_json5_file(self.sharing_file)?;
    let schema = study.get_live_schema_tip(&sharing.schema)?;
    let input_parties =
      resolve_parties(&study, &sharing.input_parties, "input party")?;
    let output_parties =
      resolve_parties(&study, &sharing.output_parties, "output party")?;
    let sharing = Sharing {
      name: sharing.name,
      schema,
      direction: sharing.direction,
      input_parties,
      output_parties,
      default_scheme: sharing.default_scheme,
      schemes: sharing.schemes,
      cache: Default::default(),
    };
    study.edit_sharing(&sk, sharing)?;
    study.to_file(&self.study_file)?;
    Ok(())
  }
}
