//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::Result;

/// A streaming reader.
pub trait DataReader {
  /// Reads as many bytes as possible into `dst`.
  ///
  /// The return value is the number of bytes that were read.
  /// Once the return value becomes less than `dst.len()`, it means
  /// there is no further data, and no further calls should be made.
  fn read(&mut self, dst: &mut [u8]) -> Result<usize>;
}
