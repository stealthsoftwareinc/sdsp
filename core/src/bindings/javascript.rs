//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

#![allow(non_snake_case)]

mod keys;
#[expect(unused_imports, reason = "Completes the JavaScript API")]
pub use keys::*;

use wasm_bindgen::prelude::*;

use crate::{
  keys::SecretKey,
  passwords::{check_password_conformance, check_password_strength},
  rng::Rng,
  zeroizing_string::ZeroizingString,
};

fn to_js_error(e: impl ToString) -> JsValue {
  js_sys::Error::new(&e.to_string()).into()
}

#[wasm_bindgen]
pub fn checkPasswordConformance(password: &str) -> Option<String> {
  match check_password_conformance(password) {
    Ok(()) => None,
    Err(e) => Some(e.to_string()),
  }
}

#[wasm_bindgen]
pub fn checkPasswordStrength(
  password: &str,
  userData: Vec<String>,
) -> Option<String> {
  let user_data = userData.iter().map(|x| x.as_ref());
  let user_data: Vec<&str> = user_data.collect();
  match check_password_strength(password, &user_data) {
    Ok(()) => None,
    Err(e) => Some(e.to_string()),
  }
}

#[wasm_bindgen]
pub fn generate_key(
  password: Option<String>,
) -> Result<js_sys::Array, JsValue> {
  let password = password.map(ZeroizingString::from_string);
  let password = password.as_ref().map(|x| x.as_str());
  let mut rng = Rng::new().map_err(to_js_error)?;
  let sk = SecretKey::generate(&mut rng).map_err(to_js_error)?;
  let pk = serde_json::to_string(sk.pk()).map_err(to_js_error)?;
  let sk = sk.to_string(password).map_err(to_js_error)?;
  let sk = js_sys::JSON::parse(&sk)?;
  let pk = js_sys::JSON::parse(&pk)?;
  let skpk = js_sys::Array::new();
  skpk.push(&sk);
  skpk.push(&pk);
  Ok(skpk)
}
