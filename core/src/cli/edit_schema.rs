//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::path::PathBuf;

use anyhow::Result;

use crate::{
  cli::Main, keys::SecretKey, schema::Schema, study::Study,
  util::SDSP_SK_PASSWORD, util::read_json5_file,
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

  /// Edited schema file
  schema_file: PathBuf,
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
    let schema: Schema = read_json5_file(self.schema_file)?;
    study.edit_schema(&sk, schema)?;
    study.to_file(&self.study_file)?;
    Ok(())
  }
}
