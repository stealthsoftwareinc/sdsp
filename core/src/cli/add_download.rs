//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::Result;
use clap::Subcommand;

use crate::{cli::Main, transports::FileAddDownload};

#[derive(clap::Args)]
pub struct Args {
  #[command(subcommand)]
  transport: AddDownloadTransport,
}

#[derive(Subcommand)]
enum AddDownloadTransport {
  /// File-based transport
  File(FileAddDownload),
}

impl Main for Args {
  fn main(self) -> Result<()> {
    match self.transport {
      AddDownloadTransport::File(args) => args.main(),
    }
  }
}
