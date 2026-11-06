//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::io::Write;

use crate::data_writer::DataWriter;

/// A [`Write`] adapter for [`DataWriter`].
pub struct DataWriterWrite {
  inner: Box<dyn DataWriter>,
}

impl DataWriterWrite {
  pub fn new(inner: Box<dyn DataWriter>) -> Self {
    Self { inner }
  }

  pub fn into_inner(self) -> Box<dyn DataWriter> {
    self.inner
  }
}

impl Write for DataWriterWrite {
  fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
    self.inner.write(buf).map_err(std::io::Error::other)?;
    Ok(buf.len())
  }

  fn flush(&mut self) -> std::io::Result<()> {
    Ok(())
  }
}
