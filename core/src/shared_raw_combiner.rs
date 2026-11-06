//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::sync::Arc;

use anyhow::Result;

use crate::{
  data_reader::DataReader, data_writer::DataWriter,
  detached_ciphertext::DetachedCiphertext, keys::SecretKey,
  schema::Schema, share_joiner::ShareJoiner, sharing::Sharing,
};

/// Combines incoming share files into a raw output file.
pub struct SharedRawCombiner {
  joiner: ShareJoiner,
  output: Box<dyn DataWriter>,
}

impl SharedRawCombiner {
  pub fn new(
    inputs: Vec<(Box<dyn DataReader>, DetachedCiphertext)>,
    sk: &SecretKey,
    schema: Arc<Schema>,
    sharing: &Sharing,
    output: Box<dyn DataWriter>,
  ) -> Result<Self> {
    let joiner = ShareJoiner::new(inputs, sk, &schema, sharing)?;
    Ok(Self { joiner, output })
  }

  pub fn run(mut self) -> Result<()> {
    while let Some(combined) = self.joiner.pop_record()? {
      self.output.write(combined)?;
    }
    self.output.finish()?;
    Ok(())
  }
}
