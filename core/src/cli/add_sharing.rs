//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::{
  collections::{BTreeSet, HashSet},
  path::PathBuf,
};

use anyhow::{Result, anyhow};

use crate::{
  cli::{Main, resolve_party},
  keys::{SecretKey, SigPublicKey},
  sharing::{Sharing, SharingCli},
  study::{Study, actions::ActionHash},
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

  /// Sharing file to add
  sharing_file: PathBuf,
}

pub(super) fn resolve_parties(
  study: &Study,
  parties: &[String],
  xput_party: &str,
) -> Result<BTreeSet<ActionHash>> {
  if parties.is_empty() {
    let e = anyhow!("You must specify at least one {xput_party}");
    return Err(e);
  }
  let mut seen: HashSet<SigPublicKey> = HashSet::new();
  let mut hashes: BTreeSet<ActionHash> = BTreeSet::new();
  for party in parties {
    let pk = resolve_party(study, party)?;
    if !seen.insert(pk.clone()) {
      let e = anyhow!("Duplicate {xput_party}: {party:?}");
      return Err(e);
    }
    let hash = study.get_sharing_party_tip(&pk)?;
    hashes.insert(hash);
  }
  Ok(hashes)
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
    study.add_sharing(&sk, sharing)?;
    study.to_file(&self.study_file)?;
    Ok(())
  }
}
