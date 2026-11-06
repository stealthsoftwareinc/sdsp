//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use core::ops::Deref;
use std::{
  io,
  io::{BufRead, Read},
};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

use crate::zeroizing_vec::ZeroizingVec;

/// Like `Zeroizing<String>`, but zeroizes reallocations properly.
pub struct ZeroizingString {
  inner: Zeroizing<String>,
}

impl ZeroizingString {
  pub fn as_str(&self) -> &str {
    &self.inner
  }

  pub fn from_string(s: String) -> Self {
    Self {
      inner: Zeroizing::new(s),
    }
  }

  pub fn new() -> Self {
    Self {
      inner: Zeroizing::new(String::new()),
    }
  }

  pub fn pop(&mut self) -> Option<char> {
    self.inner.pop()
  }

  pub fn push_str(&mut self, s: &str) {
    let new_len = self
      .inner
      .len()
      .checked_add(s.len())
      .expect("capacity overflow");
    if new_len <= self.inner.capacity() {
      self.inner.push_str(s);
      return;
    }
    let mut new_inner = String::with_capacity(new_len);
    new_inner.push_str(&self.inner);
    new_inner.push_str(s);
    self.inner.zeroize();
    *self.inner = new_inner;
  }

  pub fn read_line(
    &mut self,
    mut reader: impl BufRead,
  ) -> io::Result<usize> {
    let mut buf = ZeroizingVec::<u8>::new();
    loop {
      let (end, done) = {
        let chunk = match reader.fill_buf() {
          Ok(c) => c,
          Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
          Err(e) => return Err(e),
        };
        if chunk.is_empty() {
          break;
        }
        let i = chunk.iter().position(|&b| b == b'\n');
        let end = i.map_or(chunk.len(), |i| i + 1);
        buf.extend_from_slice(&chunk[..end]);
        (end, i.is_some())
      };
      reader.consume(end);
      if done {
        break;
      }
    }
    let s = str::from_utf8(&buf)
      .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let n = s.len();
    self.push_str(s);
    Ok(n)
  }

  pub fn read_to_string(
    &mut self,
    mut reader: impl Read,
  ) -> io::Result<usize> {
    let mut buf = ZeroizingVec::<u8>::new();
    io::copy(&mut reader, &mut buf)?;
    let s = str::from_utf8(&buf)
      .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let n = s.len();
    self.push_str(s);
    Ok(n)
  }
}

impl AsRef<[u8]> for ZeroizingString {
  fn as_ref(&self) -> &[u8] {
    self.inner.as_bytes()
  }
}

impl Deref for ZeroizingString {
  type Target = str;
  fn deref(&self) -> &str {
    &self.inner
  }
}

impl<'de> Deserialize<'de> for ZeroizingString {
  fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
  where
    D: Deserializer<'de>,
  {
    Ok(Self::from_string(String::deserialize(deserializer)?))
  }
}

impl Serialize for ZeroizingString {
  fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
  where
    S: Serializer,
  {
    self.inner.serialize(serializer)
  }
}
