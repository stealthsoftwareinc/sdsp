//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::path::PathBuf;

use anyhow::Result;

use crate::{
  cli::Main,
  study::{Study, UnvalidatedStudy},
};

#[derive(clap::Args)]
pub struct Args {
  /// Study file to update
  study_file: PathBuf,

  /// Study file whose actions to merge into the study file
  other_study_file: PathBuf,
}

impl Main for Args {
  fn main(self) -> Result<()> {
    let mut study = Study::from_file(&self.study_file)?;
    let other = UnvalidatedStudy::from_file(&self.other_study_file)?;
    study.merge(other)?;
    study.to_file(&self.study_file)?;
    Ok(())
  }
}
