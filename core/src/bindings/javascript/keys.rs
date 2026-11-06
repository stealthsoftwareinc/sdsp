//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

#![allow(non_snake_case)]

use super::to_js_error;
use crate::keys::PublicKey;
use wasm_bindgen::prelude::*;

#[wasm_bindgen(js_name = PublicKey)]
pub struct JsPublicKey {
  #[expect(dead_code, reason = "Retains the wrapped public key")]
  pk: PublicKey,
}

#[wasm_bindgen(js_class = PublicKey)]
impl JsPublicKey {
  #[wasm_bindgen(constructor)]
  pub fn new(value: JsValue) -> Result<JsPublicKey, JsValue> {
    let s = if value.is_string() {
      value.as_string().unwrap()
    } else {
      js_sys::JSON::stringify(&value)?.as_string().unwrap()
    };
    let pk: PublicKey =
      serde_json::from_str(&s).map_err(to_js_error)?;
    Ok(JsPublicKey { pk })
  }
}
