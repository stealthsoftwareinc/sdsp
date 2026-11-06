//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::Result;

/// A streaming writer.
pub trait DataWriter {
  /// Writes out all bytes from `src`.
  fn write(&mut self, src: &[u8]) -> Result<()>;

  fn finish(self: Box<Self>) -> Result<()>;
}
