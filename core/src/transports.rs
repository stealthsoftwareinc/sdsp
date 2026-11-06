//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

mod file;

#[expect(unused_imports, reason = "Completes the transport API")]
pub use file::FileProvisioner;
pub use file::{FileAddDownload, FileAddUpload, FileTransport};

use anyhow::Result;
use enum_dispatch::enum_dispatch;
use serde::{Deserialize, Serialize};

use crate::{
  data_reader::DataReader, data_writer::DataWriter,
  inline_ciphertext::ValidateInlineCiphertext,
};

#[enum_dispatch]
pub trait TransportTrait {
  fn validate(&self) -> Result<()>;

  fn upload(&self) -> Result<Box<dyn DataWriter>>;

  fn download(&self) -> Result<Box<dyn DataReader>>;
}

#[enum_dispatch(TransportTrait)]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
  File(FileTransport),
}

impl ValidateInlineCiphertext for Transport {
  fn validate(&self) -> Result<()> {
    TransportTrait::validate(self)
  }
}
