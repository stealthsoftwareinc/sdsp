//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{Context as _, Result, anyhow};
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::{
  error::SdspError,
  keys::PublicKey,
  study::{
    Study,
    actions::{Action, ActionDataTrait, ActionHash, UnvalidatedAction},
  },
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateStudy {
  pub pk: PublicKey,
  pub version: String,
}

impl CreateStudy {
  pub(crate) fn check_version(version: &str) -> Result<()> {
    let file_version = Version::parse(version)
      .with_context(|| {
        format!("Invalid study file version: {}", version)
      })
      .context(SdspError::ActionIsCorrupt)?;
    if !file_version.build.is_empty() {
      let e = anyhow!(
        "Study file version must not have build metadata: {}",
        version,
      );
      return Err(e).context(SdspError::ActionIsCorrupt);
    }
    let build_version = Version::parse(crate::BUILD_VERSION)
      .expect("Failed to parse BUILD_VERSION");
    if file_version.pre != build_version.pre {
      let e = anyhow!(
        "Study file version prerelease {:?} does not match build version prerelease {:?}",
        file_version.pre.as_str(),
        build_version.pre.as_str(),
      );
      return Err(e).context(SdspError::ActionIsCorrupt);
    }
    let file_version_caret = VersionReq::parse(&format!(
      "^{}.{}.{}",
      file_version.major, file_version.minor, file_version.patch,
    ))
    .expect("Failed to parse caret-prefixed study file version as a VersionReq");
    if !file_version_caret.matches(&Version::new(
      build_version.major,
      build_version.minor,
      build_version.patch,
    )) {
      let e = anyhow!(
        "Study file version {} is incompatible with build version {}",
        file_version,
        build_version,
      );
      return Err(e).context(SdspError::ActionIsCorrupt);
    }
    Ok(())
  }
}

impl ActionDataTrait for CreateStudy {
  fn parents(&self) -> Vec<ActionHash> {
    vec![]
  }

  fn validate(&self, action: &UnvalidatedAction) -> Result<()> {
    Self::check_version(&self.version)?;
    if action.author != *self.pk.sig_pk() {
      let e = anyhow!("Author mismatches announced public key");
      return Err(e).context(SdspError::ActionIsCorrupt);
    }
    Ok(())
  }

  fn validate_onto_study(
    &self,
    action: &Action,
    study: &mut Study,
  ) -> Result<()> {
    if study.create_study.is_some() {
      let e = Err(anyhow!(
        "A study cannot contain more than one create_study action"
      ));
      return e.context(SdspError::ActionCannotBeAdded);
    }
    study.create_study = Some(action.hash());
    study
      .joined_parties
      .insert(self.pk.sig_pk().clone(), Arc::new(self.pk.clone()));
    Ok(())
  }
}
