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
use rand::TryRng as _;

use crate::{
  buffered_hmac_rng::BufferedHmacRng,
  cli::Main,
  data_format::DataFormat,
  detached_ciphertext::DetachedCiphertext,
  keys::SecretKey,
  raw_csv_parser::RawCsvParser,
  rng::Rng,
  shared_csv_parser::SharedCsvParser,
  shared_parser::SharedParser,
  shared_raw_parser::SharedRawParser,
  sharing::SharingDirection,
  study::{Study, actions::InputPartyData},
  typed_csv_parser::TypedCsvParser,
  util::SDSP_SK_PASSWORD,
  zeroizing_vec::ZeroizingVec,
};

#[derive(clap::Args)]
pub struct Args {
  /// File to read secret key password from
  #[arg(long)]
  password_file: Option<PathBuf>,

  /// Expect the secret key to have no password
  #[arg(long, conflicts_with = "password_file")]
  no_password: bool,

  /// Study file to update
  study_file: PathBuf,

  /// File to read secret key from
  sk_file: PathBuf,

  /// Name of the sharing to define an input for
  sharing_name: String,

  /// Input file (CSV for one-to-many, share for many-to-one)
  input_file: PathBuf,

  /// Format of the input file (csv or raw)
  #[arg(long)]
  input_format: Option<DataFormat>,
}

impl Main for Args {
  fn main(self) -> Result<()> {
    let mut study = Study::from_file(&self.study_file)?;
    let sk = SecretKey::from_cli(
      self.sk_file,
      self.password_file,
      self.no_password,
      SDSP_SK_PASSWORD,
    )?;
    let sharing = match study.sharings.get(&self.sharing_name) {
      Some(s) => s,
      None => {
        let e =
          anyhow!("Sharing {:?} does not exist", self.sharing_name);
        return Err(e);
      }
    };
    let schema = sharing.cache.get().unwrap().schema.clone();
    let input_format = match sharing.direction {
      SharingDirection::OneToMany => {
        self.input_format.unwrap_or(DataFormat::Csv)
      }
      SharingDirection::ManyToOne => match self.input_format {
        Some(DataFormat::Csv) => {
          let e = anyhow!("Many-to-one input files are always raw");
          return Err(e);
        }
        Some(DataFormat::Raw) => DataFormat::Raw,
        None => DataFormat::Raw,
      },
    };
    let mut parser: Box<dyn SharedParser> = match input_format {
      DataFormat::Csv => {
        let parser = RawCsvParser::new();
        let parser = TypedCsvParser::new(parser, (*schema).clone());
        Box::new(SharedCsvParser::new_validate_only(parser, sharing)?)
      }
      DataFormat::Raw => {
        Box::new(SharedRawParser::new_validate_only(&schema, sharing)?)
      }
    };
    let file = File::open(&self.input_file).with_context(|| {
      format!("Error opening input file {:?}", self.input_file)
    })?;
    let mut reader = BufReader::new(file);
    let mut buf = [0u8; 8192];
    loop {
      let n = reader.read(&mut buf).with_context(|| {
        format!("Error reading input file {:?}", self.input_file)
      })?;
      if n == 0 {
        break;
      }
      parser.push_bytes(&buf[..n]);
      parser.validate().with_context(|| {
        format!("Error validating input file {:?}", self.input_file)
      })?;
    }
    parser.push_eof();
    parser.validate().with_context(|| {
      format!("Error validating input file {:?}", self.input_file)
    })?;
    let input_hash = parser.hash();
    let num_records = parser.num_records();

    let shared_record_size: u64 = sharing
      .shared_record_size(&schema)?
      .try_into()
      .context("Shared record size overflow")?;
    let xor_shared_record_size: u64 = sharing
      .xor_shared_record_size(&schema)?
      .try_into()
      .context("Shared record size overflow")?;

    let share_size = shared_record_size
      .checked_mul(num_records)
      .ok_or_else(|| anyhow!("Share size overflow"))?;
    let xor_share_size = match sharing.direction {
      SharingDirection::OneToMany => {
        let num_other_output_parties: u64 =
          (sharing.output_parties.len() - 1)
            .try_into()
            .context("Output parties count overflow")?;
        xor_shared_record_size
          .checked_mul(num_records)
          .and_then(|x| x.checked_mul(num_other_output_parties))
          .ok_or_else(|| anyhow!("Share size overflow"))?
      }
      SharingDirection::ManyToOne => 0,
    };

    let share_ciphertext_size =
      DetachedCiphertext::ciphertext_size(share_size)?;

    let mut rng = Rng::new()?;
    let xor_seed = if xor_share_size > 0 {
      let seed_size = BufferedHmacRng::seed_size(xor_share_size)?;
      let seed_size: usize =
        seed_size.try_into().context("Seed size overflow")?;
      let mut seed = ZeroizingVec::filled(0u8, seed_size);
      rng
        .try_fill_bytes(&mut seed)
        .context("Error generating HMAC RNG seed")?;
      Some(seed)
    } else {
      None
    };
    study.define_input(
      &sk,
      &self.sharing_name,
      InputPartyData {
        input_hash,
        input_format,
        xor_seed,
      },
      share_ciphertext_size,
      &mut rng,
    )?;
    study.to_file(&self.study_file)?;
    Ok(())
  }
}
