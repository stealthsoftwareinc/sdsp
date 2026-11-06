//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::{
  fs::File,
  io::{BufReader, BufWriter},
  path::PathBuf,
};

use anyhow::{Context as _, Result, anyhow};
use rand::TryRng as _;
use serde::{Deserialize, Serialize};

use crate::{
  cli::{Main, resolve_party},
  data_reader::DataReader,
  data_writer::DataWriter,
  keys::{SecretKey, SigPublicKey},
  read_data_reader::ReadDataReader,
  rng::Rng,
  sharing::SharingDirection,
  study::Study,
  transports::{Transport, TransportTrait},
  util::{
    SDSP_SK_PASSWORD, commit_on_flush::CommitOnFlush, file_name_slugify,
  },
  write_data_writer::WriteDataWriter,
};

fn party_alias_or_random(
  study: &Study,
  party: &SigPublicKey,
  rng: &mut Rng,
) -> Result<String> {
  if let Some(alias) =
    study.aliases_r.get(party).and_then(|s| s.iter().next())
  {
    return Ok(alias.clone());
  }
  let mut bytes = [0u8; 4];
  rng
    .try_fill_bytes(&mut bytes)
    .context("Error generating party alias substitute")?;
  Ok(hex::encode(bytes))
}

pub struct FileProvisioner;

impl FileProvisioner {
  pub fn provision(
    self,
    sharing_name: &str,
    direction: SharingDirection,
    party_alias: &str,
    rng: &mut Rng,
  ) -> Result<Transport> {
    let mut bytes = [0u8; 4];
    rng
      .try_fill_bytes(&mut bytes)
      .context("Error generating file transport name")?;
    let random = hex::encode(bytes);
    const MAX_COMPONENT_LEN: usize = 32;
    let sharing_slug =
      file_name_slugify(sharing_name, MAX_COMPONENT_LEN);
    let alias_slug = file_name_slugify(party_alias, MAX_COMPONENT_LEN);
    let random_slug = file_name_slugify(&random, MAX_COMPONENT_LEN);
    let (input_file_name, encrypted_file_name, output_file_name) =
      match direction {
        SharingDirection::OneToMany => (
          format!("{sharing_slug}.csv"),
          format!(
            "{sharing_slug}-{alias_slug}-{random_slug}.share.enc"
          ),
          format!("{sharing_slug}-{alias_slug}-{random_slug}.share"),
        ),
        SharingDirection::ManyToOne => (
          format!("{sharing_slug}-{alias_slug}-{random_slug}.share"),
          format!(
            "{sharing_slug}-{alias_slug}-{random_slug}.share.enc"
          ),
          format!("{sharing_slug}.csv"),
        ),
      };
    Ok(Transport::File(FileTransport {
      input_file_name,
      encrypted_file_name,
      output_file_name,
    }))
  }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTransport {
  pub input_file_name: String,
  pub encrypted_file_name: String,
  pub output_file_name: String,
}

impl TransportTrait for FileTransport {
  fn validate(&self) -> Result<()> {
    for (label, name) in [
      ("input_file_name", &self.input_file_name),
      ("encrypted_file_name", &self.encrypted_file_name),
      ("output_file_name", &self.output_file_name),
    ] {
      if name.is_empty() {
        let e = anyhow!("{label} is empty");
        return Err(e);
      }
      if name == "." || name == ".." {
        let e = anyhow!("{label} is {name:?}");
        return Err(e);
      }
      if name.contains('/') || name.contains('\\') {
        let e = anyhow!("{label} contains a slash or backslash");
        return Err(e);
      }
    }
    Ok(())
  }

  fn upload(&self) -> Result<Box<dyn DataWriter>> {
    let file = CommitOnFlush::open(&self.encrypted_file_name, None)?;
    Ok(Box::new(WriteDataWriter::new(BufWriter::new(file))))
  }

  fn download(&self) -> Result<Box<dyn DataReader>> {
    let file =
      File::open(&self.encrypted_file_name).with_context(|| {
        format!(
          "Error opening file {:?} for reading",
          self.encrypted_file_name,
        )
      })?;
    Ok(Box::new(ReadDataReader::new(BufReader::new(file))))
  }
}

#[derive(clap::Args)]
pub struct FileAddDownload {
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

  /// Name of the sharing to add a download for
  sharing_name: String,

  /// Output parties to add downloads for; if none are given, all
  /// output parties of the sharing are used
  output_parties: Vec<String>,
}

impl Main for FileAddDownload {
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
    let direction = sharing.direction;
    let output_parties: Vec<SigPublicKey> =
      if self.output_parties.is_empty() {
        let cache = sharing.cache.get().unwrap();
        cache.output_party_keys.keys().cloned().collect()
      } else {
        self
          .output_parties
          .iter()
          .map(|p| resolve_party(&study, p))
          .collect::<Result<Vec<_>>>()?
      };
    let mut rng = Rng::new()?;
    for output_party in output_parties {
      let party_for_alias = match direction {
        SharingDirection::OneToMany => &output_party,
        SharingDirection::ManyToOne => sk.sig_pk(),
      };
      let alias =
        party_alias_or_random(&study, party_for_alias, &mut rng)?;
      let transport = FileProvisioner.provision(
        &self.sharing_name,
        direction,
        &alias,
        &mut rng,
      )?;
      study.add_download(
        &sk,
        self.sharing_name.clone(),
        output_party,
        transport,
        &mut rng,
      )?;
    }
    study.to_file(&self.study_file)?;
    Ok(())
  }
}

#[derive(clap::Args)]
pub struct FileAddUpload {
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

  /// Name of the sharing to add an upload for
  sharing_name: String,

  /// Input parties to add uploads for; if none are given, all
  /// input parties of the sharing are used
  input_parties: Vec<String>,
}

impl Main for FileAddUpload {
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
    let direction = sharing.direction;
    let input_parties: Vec<SigPublicKey> =
      if self.input_parties.is_empty() {
        let cache = sharing.cache.get().unwrap();
        cache.input_party_keys.keys().cloned().collect()
      } else {
        self
          .input_parties
          .iter()
          .map(|p| resolve_party(&study, p))
          .collect::<Result<Vec<_>>>()?
      };
    let mut rng = Rng::new()?;
    for input_party in input_parties {
      let party_for_alias = match direction {
        SharingDirection::OneToMany => sk.sig_pk(),
        SharingDirection::ManyToOne => &input_party,
      };
      let alias =
        party_alias_or_random(&study, party_for_alias, &mut rng)?;
      let transport = FileProvisioner.provision(
        &self.sharing_name,
        direction,
        &alias,
        &mut rng,
      )?;
      study.add_upload(
        &sk,
        self.sharing_name.clone(),
        input_party,
        transport,
        &mut rng,
      )?;
    }
    study.to_file(&self.study_file)?;
    Ok(())
  }
}
