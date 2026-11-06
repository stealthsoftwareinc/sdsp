//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::io::Write;

use anyhow::Result;

use crate::data_writer::DataWriter;

/// A [`DataWriter`] adapter for [`Write`].
pub struct WriteDataWriter<W> {
  inner: W,
}

impl<W> WriteDataWriter<W> {
  pub fn new(inner: W) -> Self {
    Self { inner }
  }
}

impl<W> DataWriter for WriteDataWriter<W>
where
  W: Write,
{
  fn write(&mut self, data: &[u8]) -> Result<()> {
    self.inner.write_all(data)?;
    Ok(())
  }

  fn finish(mut self: Box<Self>) -> Result<()> {
    self.inner.flush()?;
    Ok(())
  }
}
