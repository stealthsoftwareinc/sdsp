//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::{
  io::BufWriter,
  path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, anyhow};

use crate::{
  cli::Main,
  data_format::DataFormat,
  data_reader::DataReader,
  data_writer::DataWriter,
  detached_ciphertext::DetachedCiphertext,
  detached_decryptor::DetachedDecryptor,
  keys::SecretKey,
  shared_csv_combiner::SharedCsvCombiner,
  shared_raw_combiner::SharedRawCombiner,
  sharing::SharingDirection,
  study::{
    Study,
    actions::{ActionData, ActionHash},
  },
  transports::{Transport, TransportTrait as _},
  util::{SDSP_SK_PASSWORD, commit_on_flush::CommitOnFlush},
  write_data_writer::WriteDataWriter,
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

  /// Name of the sharing to receive shares for
  sharing_name: String,

  /// Output file (share for one-to-many, CSV for many-to-one)
  output_file: Option<PathBuf>,

  /// Format of the output file (csv or raw)
  #[arg(long)]
  output_format: Option<DataFormat>,
}

fn try_receive(
  study: &Study,
  sk: &SecretKey,
  tip: ActionHash,
  output_file: &Path,
) -> Result<()> {
  let tip_action = study.get_action(&tip)?;
  let (parent_hash, share_ciphertext) = match &tip_action.data {
    ActionData::UploadSucceeded(s) => {
      (s.parent, s.share_ciphertext.clone())
    }
    _ => unreachable!(),
  };
  let parent_action = study.get_action(&parent_hash)?;
  let transport = match &parent_action.data {
    ActionData::AddDownload(a) => a
      .output_party_transport
      .decrypt(sk)
      .context("Error decrypting output_party_transport")?,
    ActionData::AddUpload(a) => a
      .output_party_transport
      .decrypt(sk)
      .context("Error decrypting output_party_transport")?,
    _ => unreachable!("UploadSucceeded parent is not a transport"),
  };
  let mut reader = transport.download()?;
  let mut decryptor = DetachedDecryptor::new(sk, &share_ciphertext)?;
  let file = CommitOnFlush::open(output_file, Some(0o600))?;
  let mut writer: Box<dyn DataWriter> =
    Box::new(WriteDataWriter::new(BufWriter::new(file)));
  let mut buf = [0u8; 8192];
  loop {
    let n = reader.read(&mut buf)?;
    let eof = n < buf.len();
    if n > 0 {
      decryptor
        .push_bytes(&buf[..n])
        .context("Error decrypting share")?;
    }
    if eof {
      decryptor.push_eof().context("Error decrypting share")?;
    }
    let plain = decryptor.plaintext();
    writer.write(plain)?;
    let plen = plain.len();
    decryptor.consume_plaintext(plen);
    if eof {
      break;
    }
  }
  writer.finish()?;
  Ok(())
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
    if !sharing_cache.output_party_keys.contains_key(sk.sig_pk()) {
      let e = anyhow!(
        "Author is not an output party of sharing {:?}",
        self.sharing_name,
      );
      return Err(e);
    }
    let my_sig_pk = sk.sig_pk().clone();
    let sharing_action = study.get_sharing_tip(&self.sharing_name)?;
    let output_format = match sharing.direction {
      SharingDirection::OneToMany => match self.output_format {
        Some(DataFormat::Csv) => {
          let e = anyhow!("One-to-many output files are always raw");
          return Err(e);
        }
        Some(DataFormat::Raw) => DataFormat::Raw,
        None => DataFormat::Raw,
      },
      SharingDirection::ManyToOne => {
        self.output_format.unwrap_or(DataFormat::Csv)
      }
    };

    match sharing.direction {
      SharingDirection::OneToMany => {
        // OneToMany has exactly one input party.
        let (_, input_party_action) =
          sharing_cache.input_party_keys.iter().next().unwrap();
        let input_party_action = *input_party_action;
        let Some(define_input_hash) =
          study.try_get_input_tip(sharing_action, input_party_action)
        else {
          let e = anyhow!(
            "No define_input exists for sharing {:?}",
            self.sharing_name,
          );
          return Err(e);
        };

        let Some(timelines) = study
          .transport_timelines
          .get(&(define_input_hash, my_sig_pk))
        else {
          let e = anyhow!(
            "No transports for sharing {:?}",
            self.sharing_name,
          );
          return Err(e);
        };
        let mut tips_to_try: Vec<ActionHash> = Vec::new();
        for timeline in timelines {
          let t = *timeline.last().unwrap();
          if matches!(
            study.get_action(&t)?.data,
            ActionData::UploadSucceeded(_)
          ) {
            tips_to_try.push(t);
          }
        }
        if tips_to_try.is_empty() {
          let e = anyhow!(
            "No ready transport for sharing {:?}",
            self.sharing_name,
          );
          return Err(e);
        }

        let output_file: PathBuf = match self.output_file {
          Some(p) => p,
          None => {
            let first_tip = *tips_to_try.first().unwrap();
            let tip_action = study.get_action(&first_tip)?;
            let parent_hash = match &tip_action.data {
              ActionData::UploadSucceeded(s) => s.parent,
              _ => unreachable!(),
            };
            let parent_action = study.get_action(&parent_hash)?;
            let transport = match &parent_action.data {
              ActionData::AddDownload(a) => a
                .output_party_transport
                .decrypt(&sk)
                .context("Error decrypting output_party_transport")?,
              ActionData::AddUpload(a) => a
                .output_party_transport
                .decrypt(&sk)
                .context("Error decrypting output_party_transport")?,
              _ => unreachable!(),
            };
            match transport {
              Transport::File(ft) => PathBuf::from(ft.output_file_name),
            }
          }
        };

        let mut succeeded_tip: Option<ActionHash> = None;
        let mut last_err: Option<anyhow::Error> = None;
        for tip in tips_to_try {
          match try_receive(&study, &sk, tip, &output_file) {
            Ok(()) => {
              succeeded_tip = Some(tip);
              break;
            }
            Err(e) => {
              study.download_failed(&sk, tip)?;
              last_err = Some(e);
            }
          }
        }
        let Some(tip) = succeeded_tip else {
          let e = last_err.unwrap();
          return Err(e).with_context(|| {
            format!(
              "All transports failed for sharing {:?}",
              self.sharing_name,
            )
          });
        };

        study.download_succeeded(&sk, tip)?;
      }
      SharingDirection::ManyToOne => {
        let schema = sharing_cache.schema.clone();

        let mut inputs: Vec<(Box<dyn DataReader>, DetachedCiphertext)> =
          Vec::with_capacity(sharing_cache.input_party_keys.len());
        let mut tips: Vec<ActionHash> =
          Vec::with_capacity(sharing_cache.input_party_keys.len());
        let mut default_output_file_name: Option<String> = None;
        // Input party positions are assigned by sorted SigPublicKey so
        // both sender and receiver agree on which position is whose
        // without any extra bookkeeping.
        for (input_sig_pk, input_party_action) in
          &sharing_cache.input_party_keys
        {
          let input_party_action = *input_party_action;
          let Some(define_input_hash) =
            study.try_get_input_tip(sharing_action, input_party_action)
          else {
            let e = anyhow!(
              "No define_input from input party {input_sig_pk:?}",
            );
            return Err(e);
          };
          let Some(timelines) = study
            .transport_timelines
            .get(&(define_input_hash, my_sig_pk.clone()))
          else {
            let e = anyhow!(
              "No transports from input party {input_sig_pk:?}",
            );
            return Err(e);
          };
          let mut chosen: Option<ActionHash> = None;
          for timeline in timelines {
            let t = *timeline.last().unwrap();
            if matches!(
              study.get_action(&t)?.data,
              ActionData::UploadSucceeded(_)
            ) {
              chosen = Some(t);
              break;
            }
          }
          let Some(tip) = chosen else {
            let e = anyhow!(
              "No ready transport from input party {input_sig_pk:?}",
            );
            return Err(e);
          };
          let tip_action = study.get_action(&tip)?;
          let (parent_hash, share_ciphertext) = match &tip_action.data {
            ActionData::UploadSucceeded(s) => {
              (s.parent, s.share_ciphertext.clone())
            }
            _ => unreachable!(),
          };
          let parent_action = study.get_action(&parent_hash)?;
          let transport = match &parent_action.data {
            ActionData::AddDownload(a) => a
              .output_party_transport
              .decrypt(&sk)
              .context("Error decrypting output_party_transport")?,
            ActionData::AddUpload(a) => a
              .output_party_transport
              .decrypt(&sk)
              .context("Error decrypting output_party_transport")?,
            _ => unreachable!(),
          };
          if default_output_file_name.is_none() {
            match &transport {
              Transport::File(ft) => {
                default_output_file_name =
                  Some(ft.output_file_name.clone());
              }
            }
          }
          let reader = transport.download()?;
          inputs.push((reader, share_ciphertext));
          tips.push(tip);
        }

        let output_file: PathBuf = match self.output_file {
          Some(p) => p,
          None => match default_output_file_name {
            Some(n) => PathBuf::from(n),
            None => {
              let e = anyhow!(
                "No output file specified and no default available for sharing {:?}",
                self.sharing_name,
              );
              return Err(e);
            }
          },
        };

        let file = CommitOnFlush::open(&output_file, Some(0o600))?;
        let output: Box<dyn DataWriter> =
          Box::new(WriteDataWriter::new(BufWriter::new(file)));

        match output_format {
          DataFormat::Csv => {
            let combiner = SharedCsvCombiner::new(
              inputs, &sk, schema, &sharing, output,
            )?;
            combiner.run()?;
          }
          DataFormat::Raw => {
            let combiner = SharedRawCombiner::new(
              inputs, &sk, schema, &sharing, output,
            )?;
            combiner.run()?;
          }
        }

        for tip in tips {
          study.download_succeeded(&sk, tip)?;
        }
      }
    }

    study.to_file(&self.study_file)?;
    Ok(())
  }
}
