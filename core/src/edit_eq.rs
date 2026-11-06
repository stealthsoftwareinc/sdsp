//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

pub trait EditEq<T> {
  /// Tests if `self` is equal to `other` with respect to editing.
  fn edit_eq(&self, other: &T) -> bool;
}
