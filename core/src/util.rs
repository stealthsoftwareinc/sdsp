//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::{io::Write, path::Path};

use anyhow::{Context as _, Result, anyhow};
use serde::de::DeserializeOwned;

pub mod commit_on_flush;
mod file_name_slugify;
#[cfg(test)]
pub mod testing;

pub use file_name_slugify::file_name_slugify;

pub const SDSP_SK_PASSWORD: &str = "SDSP_SK_PASSWORD";

pub const SDSP_NEW_SK_PASSWORD: &str = "SDSP_NEW_SK_PASSWORD";

pub fn argv0() -> String {
  std::env::args().next().unwrap_or_else(|| "sdsp".into())
}

macro_rules! de_err {
  ($($arg:tt)*) => {
    serde::de::Error::custom(format_args!($($arg)*))
  };
}
pub(crate) use de_err;

pub fn read_text_file(path: impl AsRef<Path>) -> Result<String> {
  let path = path.as_ref();
  let e = || format!("Error reading file {path:?}");
  let x = std::fs::read_to_string(path).with_context(e)?;
  Ok(x)
}

pub fn read_json_file<T>(path: impl AsRef<Path>) -> Result<T>
where
  T: DeserializeOwned,
{
  let path = path.as_ref();
  let x = read_text_file(path)?;
  let e = || format!("Error parsing file {path:?}");
  let x = serde_json::from_str(&x).with_context(e)?;
  Ok(x)
}

pub fn read_json5_file<T>(path: impl AsRef<Path>) -> Result<T>
where
  T: DeserializeOwned,
{
  let path = path.as_ref();
  let x = read_text_file(path)?;
  let e = || format!("Error parsing file {path:?}");
  let x = json5::from_str(&x).with_context(e)?;
  Ok(x)
}

pub fn write_file(
  path: impl AsRef<Path>,
  content: impl AsRef<[u8]>,
  mode: Option<u32>,
) -> Result<()> {
  let path = path.as_ref();
  match path.symlink_metadata() {
    Ok(metadata) if !metadata.is_file() => {
      Err(anyhow!(
        "Path unexpectedly exists as a non-regular file: {path:?}"
      ))?;
    }
    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
      Err(e)
        .context(format!("Error reading metadata for file {path:?}"))?;
    }
    _ => {}
  }
  let content = content.as_ref();
  let mut options = atomic_write_file::OpenOptions::new();
  if let Some(mode) = mode {
    #[cfg(unix)]
    {
      use std::os::unix::fs::OpenOptionsExt as _;
      options.mode(mode);
    }
  }
  let mut file = options
    .open(path)
    .with_context(|| format!("Error opening file {path:?}"))?;
  file
    .write_all(content)
    .with_context(|| format!("Error writing to file {path:?}"))?;
  file
    .commit()
    .with_context(|| format!("Error writing to file {path:?}"))?;
  Ok(())
}
