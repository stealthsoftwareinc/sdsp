//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

mod keys;

use pyo3::{exceptions::PyRuntimeError, prelude::*};

fn to_py_err(e: impl ToString) -> PyErr {
  PyRuntimeError::new_err(e.to_string())
}

#[pymodule]
pub mod sdsp {

  #[pymodule_export]
  use super::keys::PyPublicKey;

  use pyo3::prelude::*;
  use pythonize::pythonize;

  use crate::{
    keys::SecretKey, rng::Rng, zeroizing_string::ZeroizingString,
  };

  use super::to_py_err;

  #[pyfunction]
  pub fn check_password_conformance(password: &str) -> Option<String> {
    match crate::passwords::check_password_conformance(password) {
      Ok(()) => None,
      Err(e) => Some(e.to_string()),
    }
  }

  #[pyfunction]
  #[pyo3(signature = (password=None))]
  pub fn generate_key(
    py: Python<'_>,
    password: Option<String>,
  ) -> PyResult<(Py<PyAny>, Py<PyAny>)> {
    let password = password.map(ZeroizingString::from_string);
    let password = password.as_ref().map(|x| x.as_str());
    let mut rng = Rng::new().map_err(to_py_err)?;
    let sk = SecretKey::generate(&mut rng).map_err(to_py_err)?;
    let pk = pythonize(py, sk.pk()).map_err(to_py_err)?;
    let sk = sk.to_string(password).map_err(to_py_err)?;
    let json = py.import("json")?;
    let sk = json.call_method1("loads", (&*sk,)).map_err(to_py_err)?;
    Ok((sk.unbind(), pk.unbind()))
  }
}
