//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SdspError {
  #[error("Action cannot be added to study")]
  ActionCannotBeAdded,

  #[error("Action is corrupt")]
  ActionIsCorrupt,

  #[error("Study is corrupt")]
  StudyIsCorrupt,

  #[error("Studies cannot be merged")]
  StudiesCannotBeMerged,
}
