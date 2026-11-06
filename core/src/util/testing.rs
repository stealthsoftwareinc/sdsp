//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use core::fmt::{Debug, Display};

#[track_caller]
pub fn assert_err<T: Debug, E: Display>(
  result: Result<T, E>,
  substrings: &[&str],
) {
  match result {
    Ok(x) => {
      panic!("Expected Err containing {substrings:?}, got Ok({x:?})")
    }
    Err(e) => {
      let e = format!("{e:#}");
      for s in substrings {
        assert!(
          e.contains(s),
          "Expected Err containing {substrings:?}, got Err({e:?})",
        );
      }
    }
  }
}
