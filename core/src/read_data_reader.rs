//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::io::Read;

use anyhow::Result;

use crate::data_reader::DataReader;

/// A [`DataReader`] adapter for [`Read`].
pub struct ReadDataReader<R> {
  inner: R,
}

impl<R> ReadDataReader<R> {
  pub fn new(inner: R) -> Self {
    Self { inner }
  }
}

impl<R> DataReader for ReadDataReader<R>
where
  R: Read,
{
  fn read(&mut self, dst: &mut [u8]) -> Result<usize> {
    let mut n = 0;
    while n < dst.len() {
      let k = self.inner.read(&mut dst[n..])?;
      if k == 0 {
        break;
      }
      n += k;
    }
    Ok(n)
  }
}
