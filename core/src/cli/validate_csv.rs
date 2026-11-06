//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::{
  fs::File,
  io::{BufReader, Read},
  path::PathBuf,
};

use anyhow::{Context as _, Result, anyhow};

use crate::{
  cli::Main, raw_csv_parser::RawCsvParser, study::Study,
  typed_csv_parser::TypedCsvParser,
};

#[derive(clap::Args)]
pub struct Args {
  /// Study file to read
  study_file: PathBuf,

  /// Name of the schema to validate against
  schema_name: String,

  /// CSV file to validate
  csv_file: PathBuf,
}

impl Main for Args {
  fn main(self) -> Result<()> {
    let study = Study::from_file(&self.study_file)?;
    let schema = match study.schemas.get(&self.schema_name) {
      Some(s) => s.clone(),
      None => {
        let e = anyhow!("Schema {:?} does not exist", self.schema_name);
        return Err(e);
      }
    };
    let parser = RawCsvParser::new();
    let mut parser = TypedCsvParser::new(parser, schema);
    let file = File::open(&self.csv_file).with_context(|| {
      format!("Error opening CSV file {:?}", self.csv_file)
    })?;
    let mut reader = BufReader::new(file);
    let mut buf = [0u8; 8192];
    loop {
      let n = reader.read(&mut buf).with_context(|| {
        format!("Error reading CSV file {:?}", self.csv_file)
      })?;
      if n == 0 {
        break;
      }
      parser.push_bytes(&buf[..n]);
      parser.validate().with_context(|| {
        format!("Error validating CSV file {:?}", self.csv_file)
      })?;
    }
    parser.push_eof();
    parser.validate().with_context(|| {
      format!("Error validating CSV file {:?}", self.csv_file)
    })?;
    Ok(())
  }
}
