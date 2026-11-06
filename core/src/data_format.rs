//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::str::FromStr;

use anyhow::anyhow;
use serde::{Deserialize, Serialize};

/// The format of an input or output data file.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DataFormat {
  Csv,
  Raw,
}

impl FromStr for DataFormat {
  type Err = anyhow::Error;

  fn from_str(s: &str) -> Result<Self, Self::Err> {
    match s {
      "csv" => Ok(Self::Csv),
      "raw" => Ok(Self::Raw),
      _ => {
        let e = anyhow!("Unknown data format: {s:?}");
        Err(e)
      }
    }
  }
}
