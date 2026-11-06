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
  cli::Main,
  data_format::DataFormat,
  data_writer::DataWriter,
  detached_encryptor::DetachedEncryptor,
  keys::{PublicKey, SecretKey},
  raw_csv_parser::RawCsvParser,
  rng::Rng,
  share_encryptor::ShareEncryptor,
  shared_csv_parser::SharedCsvParser,
  shared_parser::SharedParser,
  shared_raw_parser::SharedRawParser,
  sharing::SharingDirection,
  study::{
    Study,
    actions::{ActionData, ActionHash},
  },
  transports::{Transport, TransportTrait as _},
  typed_csv_parser::TypedCsvParser,
  util::SDSP_SK_PASSWORD,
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

  /// Name of the sharing to send shares for
  sharing_name: String,

  /// Input file (CSV for one-to-many, share for many-to-one)
  input_file: Option<PathBuf>,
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
      Some(s) => s.clone(),
      None => {
        let e =
          anyhow!("Sharing {:?} does not exist", self.sharing_name);
        return Err(e);
      }
    };
    let sharing_cache = sharing.cache.get().unwrap();
    let schema = sharing_cache.schema.clone();
    let Some(party_action) =
      sharing_cache.input_party_keys.get(sk.sig_pk())
    else {
      let e = anyhow!(
        "Author is not an input party of sharing {:?}",
        self.sharing_name,
      );
      return Err(e);
    };
    let party_action = *party_action;
    let sharing_action = study.get_sharing_tip(&self.sharing_name)?;
    let Some(define_input_hash) =
      study.try_get_input_tip(sharing_action, party_action)
    else {
      let e = anyhow!(
        "No define_input exists for sharing {:?}",
        self.sharing_name,
      );
      return Err(e);
    };
    let define_input_action = study.get_action(&define_input_hash)?;
    let define_input = match &define_input_action.data {
      ActionData::DefineInput(x) => x,
      _ => unreachable!("Input timeline tip is not a define_input"),
    };
    let input_party_data =
      define_input
        .input_party_data
        .decrypt(&sk)
        .context("Error decrypting input_party_data")?;
    let input_hash = input_party_data.input_hash;
    let input_format = input_party_data.input_format;
    let xor_seed = input_party_data.xor_seed;

    match sharing.direction {
      SharingDirection::OneToMany => {
        let mut public_keys: Vec<PublicKey> =
          Vec::with_capacity(sharing_cache.output_party_keys.len());
        let mut writers_per_position: Vec<Vec<Box<dyn DataWriter>>> =
          Vec::with_capacity(sharing_cache.output_party_keys.len());
        let mut actions_per_position: Vec<Vec<ActionHash>> =
          Vec::with_capacity(sharing_cache.output_party_keys.len());
        let mut default_input_file_name: Option<String> = None;
        // Share positions are assigned by sorted SigPublicKey so both
        // sender and receiver agree on which position is whose without
        // any extra bookkeeping.
        for sig_pk in sharing_cache.output_party_keys.keys() {
          let pk = study.get_public_key(sig_pk)?;
          let mut writers: Vec<Box<dyn DataWriter>> = Vec::new();
          let mut actions: Vec<ActionHash> = Vec::new();
          if let Some(timelines) = study
            .transport_timelines
            .get(&(define_input_hash, sig_pk.clone()))
          {
            for timeline in timelines {
              let tip = *timeline.last().unwrap();
              let tip_action = study.get_action(&tip)?;
              let transport = match &tip_action.data {
                ActionData::AddDownload(a) => a
                  .input_party_transport
                  .decrypt(&sk)
                  .context("Error decrypting input_party_transport")?,
                ActionData::AddUpload(a) => a
                  .input_party_transport
                  .decrypt(&sk)
                  .context("Error decrypting input_party_transport")?,
                _ => continue,
              };
              if default_input_file_name.is_none() {
                match &transport {
                  Transport::File(ft) => {
                    default_input_file_name =
                      Some(ft.input_file_name.clone());
                  }
                }
              }
              writers.push(transport.upload()?);
              actions.push(tip);
            }
          }
          public_keys.push((**pk).clone());
          writers_per_position.push(writers);
          actions_per_position.push(actions);
        }

        if actions_per_position.iter().all(|v| v.is_empty()) {
          let e = anyhow!(
            "No pending transports for sharing {:?}",
            self.sharing_name,
          );
          return Err(e);
        }

        let input_file: PathBuf = match self.input_file {
          Some(p) => p,
          None => match default_input_file_name {
            Some(n) => PathBuf::from(n),
            None => {
              let e = anyhow!(
                "No input file specified and no default available for sharing {:?}",
                self.sharing_name,
              );
              return Err(e);
            }
          },
        };

        let mut rng = Rng::new()?;
        let parser: Box<dyn SharedParser> = match input_format {
          DataFormat::Csv => {
            let typed = TypedCsvParser::new(
              RawCsvParser::new(),
              (*schema).clone(),
            );
            Box::new(SharedCsvParser::new(typed, &sharing, xor_seed)?)
          }
          DataFormat::Raw => {
            Box::new(SharedRawParser::new(&schema, &sharing, xor_seed)?)
          }
        };
        let mut encryptor = ShareEncryptor::new(
          parser,
          input_hash,
          public_keys,
          writers_per_position,
          &mut rng,
        )?;

        let file = File::open(&input_file).with_context(|| {
          format!("Error opening input file {:?}", input_file)
        })?;
        let mut reader = BufReader::new(file);
        let mut buf = [0u8; 8192];
        loop {
          let n = reader.read(&mut buf).with_context(|| {
            format!("Error reading input file {:?}", input_file)
          })?;
          if n == 0 {
            break;
          }
          encryptor
            .push_bytes(&buf[..n])
            .context("Error generating shares")?;
        }
        encryptor.push_eof().context("Error generating shares")?;
        let ciphertexts = encryptor
          .finish(&mut rng)
          .context("Error finishing transport")?;

        for (actions, ctxts) in
          actions_per_position.into_iter().zip(ciphertexts)
        {
          for (tip, ctxt) in actions.into_iter().zip(ctxts) {
            study.upload_succeeded(&sk, tip, ctxt)?;
          }
        }
      }
      SharingDirection::ManyToOne => {
        let (sig_pk, _) =
          sharing_cache.output_party_keys.iter().next().unwrap();
        let pk = (**study.get_public_key(sig_pk)?).clone();

        let mut writers: Vec<Box<dyn DataWriter>> = Vec::new();
        let mut tips: Vec<ActionHash> = Vec::new();
        let mut default_input_file_name: Option<String> = None;
        if let Some(timelines) = study
          .transport_timelines
          .get(&(define_input_hash, sig_pk.clone()))
        {
          for timeline in timelines {
            let tip = *timeline.last().unwrap();
            let tip_action = study.get_action(&tip)?;
            let transport = match &tip_action.data {
              ActionData::AddDownload(a) => a
                .input_party_transport
                .decrypt(&sk)
                .context("Error decrypting input_party_transport")?,
              ActionData::AddUpload(a) => a
                .input_party_transport
                .decrypt(&sk)
                .context("Error decrypting input_party_transport")?,
              _ => continue,
            };
            if default_input_file_name.is_none() {
              match &transport {
                Transport::File(ft) => {
                  default_input_file_name =
                    Some(ft.input_file_name.clone());
                }
              }
            }
            writers.push(transport.upload()?);
            tips.push(tip);
          }
        }
        if tips.is_empty() {
          let e = anyhow!(
            "No pending transports for sharing {:?}",
            self.sharing_name,
          );
          return Err(e);
        }

        let input_file: PathBuf = match self.input_file {
          Some(p) => p,
          None => match default_input_file_name {
            Some(n) => PathBuf::from(n),
            None => {
              let e = anyhow!(
                "No input file specified and no default available for sharing {:?}",
                self.sharing_name,
              );
              return Err(e);
            }
          },
        };

        let mut rng = Rng::new()?;
        let mut encryptors: Vec<DetachedEncryptor> = writers
          .into_iter()
          .map(|w| DetachedEncryptor::new(w, pk.clone(), &mut rng))
          .collect::<Result<Vec<_>>>()?;
        let mut parser = SharedRawParser::new(&schema, &sharing, None)?;

        let file = File::open(&input_file).with_context(|| {
          format!("Error opening input file {:?}", input_file)
        })?;
        let mut reader = BufReader::new(file);
        let mut buf = [0u8; 8192];
        loop {
          let n = reader.read(&mut buf).with_context(|| {
            format!("Error reading input file {:?}", input_file)
          })?;
          if n == 0 {
            break;
          }
          parser.push_bytes(&buf[..n]);
          parser.validate().with_context(|| {
            format!("Error validating input file {:?}", input_file)
          })?;
          for e in &mut encryptors {
            e.write(&buf[..n]).context("Error encrypting share")?;
          }
        }
        parser.push_eof();
        parser.validate().with_context(|| {
          format!("Error validating input file {:?}", input_file)
        })?;
        if parser.hash() != input_hash {
          let e = anyhow!("Share hash mismatch");
          return Err(e);
        }

        let ciphertexts: Vec<_> = encryptors
          .into_iter()
          .map(|e| {
            e.finish(&mut rng).context("Error finishing transport")
          })
          .collect::<Result<Vec<_>>>()?;

        for (tip, ctxt) in tips.into_iter().zip(ciphertexts) {
          study.upload_succeeded(&sk, tip, ctxt)?;
        }
      }
    }

    study.to_file(&self.study_file)?;
    Ok(())
  }
}
