//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::{io::Write, path::Path};

use anyhow::{Context as _, Result};
use atomic_write_file::AtomicWriteFile;

/// A [`Write`] wrapper for [`AtomicWriteFile`] that commits on flush.
///
/// This pairs with adapters such as
/// [`WriteDataWriter`](crate::write_data_writer::WriteDataWriter)
/// that flush exactly once after all writes.
pub struct CommitOnFlush(Option<AtomicWriteFile>);

impl CommitOnFlush {
  pub fn open(
    path: impl AsRef<Path>,
    mode: Option<u32>,
  ) -> Result<Self> {
    let path = path.as_ref();
    let mut options = atomic_write_file::OpenOptions::new();
    if let Some(mode) = mode {
      #[cfg(unix)]
      {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(mode);
      }
    }
    let file = options
      .open(path)
      .with_context(|| format!("Error opening file {path:?}"))?;
    Ok(Self(Some(file)))
  }
}

impl Write for CommitOnFlush {
  fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
    self.0.as_mut().expect("write after commit").write(buf)
  }

  fn flush(&mut self) -> std::io::Result<()> {
    if let Some(file) = self.0.take() {
      file.commit()?;
    }
    Ok(())
  }
}
