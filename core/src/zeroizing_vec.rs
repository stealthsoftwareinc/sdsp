//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use core::{
  fmt, mem,
  ops::{Deref, DerefMut},
};
use std::io;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

/// Like `Zeroizing<Vec<T>>`, but zeroizes reallocations properly.
pub struct ZeroizingVec<T: Zeroize> {
  inner: Zeroizing<Vec<T>>,
}

impl<T: Zeroize> ZeroizingVec<T> {
  #[expect(dead_code, reason = "Completes the zeroizing vector API")]
  pub fn capacity(&self) -> usize {
    self.inner.capacity()
  }

  pub fn clear(&mut self) {
    self.inner.zeroize();
  }

  pub fn drop_front(&mut self, n: usize)
  where
    T: Copy,
  {
    assert!(n <= self.inner.len(), "drop_front past end");
    let new_len = self.inner.len() - n;
    self.inner.copy_within(n.., 0);
    self.truncate(new_len);
  }

  pub fn extend_from_slice(&mut self, slice: &[T])
  where
    T: Clone,
  {
    let new_len = self
      .inner
      .len()
      .checked_add(slice.len())
      .expect("capacity overflow");
    if new_len <= self.inner.capacity() {
      self.inner.extend_from_slice(slice);
      return;
    }
    let mut new_inner: Vec<T> = Vec::with_capacity(new_len);
    new_inner.extend_from_slice(&self.inner);
    new_inner.extend_from_slice(slice);
    self.inner.zeroize();
    *self.inner = new_inner;
  }

  pub fn filled(value: T, n: usize) -> Self
  where
    T: Clone,
  {
    let mut v = Self::new();
    v.resize(n, value);
    v
  }

  #[expect(dead_code, reason = "Completes the zeroizing vector API")]
  pub fn from_slice(slice: &[T]) -> Self
  where
    T: Clone,
  {
    Self::from_vec(slice.to_vec())
  }

  pub fn from_vec(v: Vec<T>) -> Self {
    Self {
      inner: Zeroizing::new(v),
    }
  }

  pub fn into_vec(mut self) -> Vec<T> {
    mem::take(&mut *self.inner)
  }

  pub fn new() -> Self {
    Self {
      inner: Zeroizing::new(Vec::new()),
    }
  }

  pub fn resize(&mut self, new_len: usize, value: T)
  where
    T: Clone,
  {
    if new_len <= self.inner.len() {
      self.truncate(new_len);
      return;
    }
    if new_len <= self.inner.capacity() {
      self.inner.resize(new_len, value);
      return;
    }
    let mut new_inner: Vec<T> = Vec::with_capacity(new_len);
    new_inner.extend_from_slice(&self.inner);
    new_inner.resize(new_len, value);
    self.inner.zeroize();
    *self.inner = new_inner;
  }

  pub fn truncate(&mut self, len: usize) {
    if len >= self.inner.len() {
      return;
    }
    for x in &mut self.inner[len..] {
      x.zeroize();
    }
    self.inner.truncate(len);
  }
}

impl<T: Zeroize> AsMut<[T]> for ZeroizingVec<T> {
  fn as_mut(&mut self) -> &mut [T] {
    &mut self.inner
  }
}

impl<T: Zeroize> AsRef<[T]> for ZeroizingVec<T> {
  fn as_ref(&self) -> &[T] {
    &self.inner
  }
}

impl<T: Zeroize + Clone> Clone for ZeroizingVec<T> {
  fn clone(&self) -> Self {
    let mut new = Self::new();
    new.extend_from_slice(&self.inner);
    new
  }
}

impl<T: Zeroize> fmt::Debug for ZeroizingVec<T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ZeroizingVec")
      .field("len", &self.inner.len())
      .field("capacity", &self.inner.capacity())
      .finish()
  }
}

impl<T: Zeroize> Default for ZeroizingVec<T> {
  fn default() -> Self {
    Self::new()
  }
}

impl<T: Zeroize> Deref for ZeroizingVec<T> {
  type Target = [T];
  fn deref(&self) -> &[T] {
    &self.inner
  }
}

impl<T: Zeroize> DerefMut for ZeroizingVec<T> {
  fn deref_mut(&mut self) -> &mut [T] {
    &mut self.inner
  }
}

impl<'de> Deserialize<'de> for ZeroizingVec<u8> {
  fn deserialize<D: Deserializer<'de>>(
    deserializer: D,
  ) -> Result<Self, D::Error> {
    let s = Zeroizing::new(String::deserialize(deserializer)?);
    URL_SAFE_NO_PAD
      .decode(&*s)
      .map(Self::from_vec)
      .map_err(serde::de::Error::custom)
  }
}

impl Serialize for ZeroizingVec<u8> {
  fn serialize<S: Serializer>(
    &self,
    serializer: S,
  ) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&URL_SAFE_NO_PAD.encode(self))
  }
}

impl io::Write for ZeroizingVec<u8> {
  fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
    self.extend_from_slice(buf);
    Ok(buf.len())
  }

  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

impl<T: Zeroize> Zeroize for ZeroizingVec<T> {
  fn zeroize(&mut self) {
    self.inner.zeroize();
  }
}
