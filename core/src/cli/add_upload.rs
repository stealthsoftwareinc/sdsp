//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::Result;
use clap::Subcommand;

use crate::{cli::Main, transports::FileAddUpload};

#[derive(clap::Args)]
pub struct Args {
  #[command(subcommand)]
  transport: AddUploadTransport,
}

#[derive(Subcommand)]
enum AddUploadTransport {
  /// File-based transport
  File(FileAddUpload),
}

impl Main for Args {
  fn main(self) -> Result<()> {
    match self.transport {
      AddUploadTransport::File(args) => args.main(),
    }
  }
}
