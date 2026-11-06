//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::path::PathBuf;

use anyhow::Result;

use crate::{
  cli::Main,
  keys::SecretKey,
  util::{SDSP_NEW_SK_PASSWORD, SDSP_SK_PASSWORD},
};

#[derive(clap::Args)]
pub struct Args {
  /// File to read old secret key password from
  #[arg(long)]
  password_file: Option<PathBuf>,

  /// Expect the old secret key to have no password
  #[arg(long, conflicts_with = "password_file")]
  no_password: bool,

  /// File to read new secret key password from
  #[arg(long)]
  new_password_file: Option<PathBuf>,

  /// Don't encrypt the new secret key with a password
  #[arg(long, conflicts_with = "new_password_file")]
  new_no_password: bool,

  /// Secret key file to update
  sk_file: PathBuf,
}

impl Main for Args {
  fn main(self) -> Result<()> {
    let sk = SecretKey::from_cli(
      &self.sk_file,
      self.password_file,
      self.no_password,
      SDSP_SK_PASSWORD,
    )?;
    let password = SecretKey::read_password_from_cli(
      self.new_password_file,
      self.new_no_password,
      SDSP_NEW_SK_PASSWORD,
      true,
    )?;
    let password = password.as_ref().map(|x| x.as_str());
    sk.to_file(&self.sk_file, password)?;
    Ok(())
  }
}
