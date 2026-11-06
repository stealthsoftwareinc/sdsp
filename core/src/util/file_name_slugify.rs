//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

/// Converts `src` into a slug that can be used as part of a file name.
pub fn file_name_slugify(src: &str, max_length: usize) -> String {
  let mut dst = String::new();
  let allowed_punctuation = "-._";
  let mut prev_alphanumeric = false;
  for c in src.chars() {
    let c = c.to_ascii_lowercase();
    if c.is_ascii_alphanumeric() {
      dst.push(c);
      prev_alphanumeric = true;
    } else if prev_alphanumeric {
      if allowed_punctuation.contains(c) {
        dst.push(c);
      } else {
        dst.push('_');
      }
      prev_alphanumeric = false;
    }
  }
  dst.truncate(max_length);
  if dst.ends_with(|c: char| !c.is_ascii_alphanumeric()) {
    dst.pop();
  }
  if dst.is_empty() {
    dst.push_str("unknown");
    dst.truncate(max_length);
  }
  dst
}
