//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use super::to_py_err;
use crate::keys::PublicKey;
use pyo3::prelude::*;

#[pyclass(name = "PublicKey")]
pub struct PyPublicKey {
  #[expect(dead_code, reason = "Retains the wrapped public key")]
  pk: PublicKey,
}

#[pymethods]
impl PyPublicKey {
  #[new]
  pub fn new(value: &Bound<'_, PyAny>) -> PyResult<PyPublicKey> {
    let s = if let Ok(s) = value.extract::<String>() {
      s
    } else {
      let json = value.py().import("json")?;
      json.call_method1("dumps", (value,))?.extract::<String>()?
    };
    let pk: PublicKey = serde_json::from_str(&s).map_err(to_py_err)?;
    Ok(PyPublicKey { pk })
  }
}
