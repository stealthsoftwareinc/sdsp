//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::path::PathBuf;

use anyhow::Result;

use crate::{
  cli::Main, keys::SecretKey, rng::Rng, util::SDSP_SK_PASSWORD,
};

#[derive(clap::Args)]
pub struct Args {
  /// File to read secret key password from
  #[arg(long)]
  password_file: Option<PathBuf>,

  /// Don't encrypt the secret key with a password
  #[arg(long, conflicts_with = "password_file")]
  no_password: bool,

  /// File to write secret key to
  sk_file: PathBuf,

  /// File to write public key to
  pk_file: Option<PathBuf>,
}

impl Main for Args {
  fn main(self) -> Result<()> {
    let mut rng = Rng::new()?;
    let sk = SecretKey::generate(&mut rng)?;
    if let Some(pk_file) = self.pk_file {
      sk.pk().to_file(&pk_file)?;
    }
    let password = SecretKey::read_password_from_cli(
      self.password_file,
      self.no_password,
      SDSP_SK_PASSWORD,
      true,
    )?;
    let password = password.as_ref().map(|x| x.as_str());
    sk.to_file(self.sk_file, password)?;
    Ok(())
  }
}
