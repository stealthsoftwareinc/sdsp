//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{Result, anyhow};

const MIN_PASSWORD_LENGTH: usize = 10;

/// Checks if a password is conformant.
///
/// Non-conformant passwords must be rejected.
pub fn check_password_conformance(password: &str) -> Result<()> {
  if password.contains('\n') || password.contains('\r') {
    return Err(anyhow!(
      "Password must not contain newline characters"
    ));
  }
  if password.chars().count() < MIN_PASSWORD_LENGTH {
    return Err(anyhow!(
      "Password must be at least {MIN_PASSWORD_LENGTH} characters"
    ));
  }
  Ok(())
}

/// Checks if a password is strong.
///
/// Non-strong passwords need not be rejected, but should generally
/// produce a warning.
pub fn check_password_strength(
  password: &str,
  user_data: &[&str],
) -> Result<()> {
  let entropy = zxcvbn::zxcvbn(password, user_data);
  let score: u8 = entropy.score().into();
  if score >= 3 {
    return Ok(());
  }
  if let Some(feedback) = entropy.feedback() {
    if let Some(warning) = feedback.warning() {
      let mut e = warning.to_string();
      if e.ends_with('.') {
        e.pop();
      }
      return Err(anyhow!(e));
    }
    if let Some(suggestion) = feedback.suggestions().first() {
      let mut e = suggestion.to_string();
      if e.ends_with('.') {
        e.pop();
      }
      return Err(anyhow!(e));
    }
  }
  Err(anyhow!("This is a weak password"))
}
