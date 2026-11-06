//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::sync::Arc;

use anyhow::{Result, anyhow};

use crate::{
  data_reader::DataReader,
  data_writer::DataWriter,
  data_writer_write::DataWriterWrite,
  detached_ciphertext::DetachedCiphertext,
  keys::SecretKey,
  schema::{FieldType, IntType, IntValue, Schema},
  share_joiner::ShareJoiner,
  sharing::Sharing,
};

pub struct SharedCsvCombiner {
  joiner: ShareJoiner,
  schema: Arc<Schema>,
  field_ends: Vec<usize>,
  writer: csv::Writer<DataWriterWrite>,
}

impl SharedCsvCombiner {
  pub fn new(
    inputs: Vec<(Box<dyn DataReader>, DetachedCiphertext)>,
    sk: &SecretKey,
    schema: Arc<Schema>,
    sharing: &Sharing,
    output: Box<dyn DataWriter>,
  ) -> Result<Self> {
    let joiner = ShareJoiner::new(inputs, sk, &schema, sharing)?;
    let field_ends = joiner.field_ends().to_vec();
    let writer = csv::Writer::from_writer(DataWriterWrite::new(output));
    Ok(Self {
      joiner,
      schema,
      field_ends,
      writer,
    })
  }

  pub fn run(mut self) -> Result<()> {
    let header: Vec<&str> =
      self.schema.fields.iter().map(|f| f.name.as_str()).collect();
    self.writer.write_record(&header)?;
    while let Some(combined) = self.joiner.pop_record()? {
      let fields = &self.schema.fields;
      let mut row: Vec<String> = Vec::with_capacity(fields.len());
      for (field_i, field) in fields.iter().enumerate() {
        let start = if field_i == 0 {
          0
        } else {
          self.field_ends[field_i - 1]
        };
        let end = self.field_ends[field_i];
        row.push(field_to_csv(&field.type_, &combined[start..end])?);
      }
      self.writer.write_record(&row)?;
    }
    let dw_write = self
      .writer
      .into_inner()
      .map_err(|e| anyhow!("CSV writer flush failed: {e}"))?;
    let inner = dw_write.into_inner();
    inner.finish()?;
    Ok(())
  }
}

fn field_to_csv(type_: &FieldType, bytes: &[u8]) -> Result<String> {
  Ok(match type_ {
    FieldType::I8 => i8::from_le_bytes(bytes.try_into()?).to_string(),
    FieldType::U8 => u8::from_le_bytes(bytes.try_into()?).to_string(),
    FieldType::I16 => i16::from_le_bytes(bytes.try_into()?).to_string(),
    FieldType::U16 => u16::from_le_bytes(bytes.try_into()?).to_string(),
    FieldType::I32 => i32::from_le_bytes(bytes.try_into()?).to_string(),
    FieldType::U32 => u32::from_le_bytes(bytes.try_into()?).to_string(),
    FieldType::I64 => i64::from_le_bytes(bytes.try_into()?).to_string(),
    FieldType::U64 => u64::from_le_bytes(bytes.try_into()?).to_string(),
    FieldType::I128 => {
      i128::from_le_bytes(bytes.try_into()?).to_string()
    }
    FieldType::U128 => {
      u128::from_le_bytes(bytes.try_into()?).to_string()
    }
    FieldType::F32 => f32::from_le_bytes(bytes.try_into()?).to_string(),
    FieldType::F64 => f64::from_le_bytes(bytes.try_into()?).to_string(),
    FieldType::Enum(t) => {
      let value = read_int(t.type_, bytes)?;
      let name = t.values.iter().find(|(_, v)| **v == value);
      let Some((name, _)) = name else {
        let e = anyhow!("Unknown enum value: {value:?}");
        return Err(e);
      };
      name.clone()
    }
    FieldType::Text(_) => {
      let end = bytes
        .iter()
        .rposition(|&b| b != 0)
        .map(|i| i + 1)
        .unwrap_or(0);
      std::str::from_utf8(&bytes[..end])?.to_string()
    }
    FieldType::Blob(_) => hex::encode(bytes),
    FieldType::FixedPoint(t) => {
      let n = match read_int(t.type_, bytes)? {
        IntValue::Signed(x) => x as f64,
        IntValue::Unsigned(x) => x as f64,
      };
      (n / t.scalar as f64).to_string()
    }
  })
}

fn read_int(int_type: IntType, bytes: &[u8]) -> Result<IntValue> {
  Ok(match int_type {
    IntType::I8 => {
      IntValue::Signed(i8::from_le_bytes(bytes.try_into()?) as i128)
    }
    IntType::U8 => {
      IntValue::Signed(u8::from_le_bytes(bytes.try_into()?) as i128)
    }
    IntType::I16 => {
      IntValue::Signed(i16::from_le_bytes(bytes.try_into()?) as i128)
    }
    IntType::U16 => {
      IntValue::Signed(u16::from_le_bytes(bytes.try_into()?) as i128)
    }
    IntType::I32 => {
      IntValue::Signed(i32::from_le_bytes(bytes.try_into()?) as i128)
    }
    IntType::U32 => {
      IntValue::Signed(u32::from_le_bytes(bytes.try_into()?) as i128)
    }
    IntType::I64 => {
      IntValue::Signed(i64::from_le_bytes(bytes.try_into()?) as i128)
    }
    IntType::U64 => {
      IntValue::Signed(u64::from_le_bytes(bytes.try_into()?) as i128)
    }
    IntType::I128 => {
      IntValue::Signed(i128::from_le_bytes(bytes.try_into()?))
    }
    IntType::U128 => {
      let u = u128::from_le_bytes(bytes.try_into()?);
      match i128::try_from(u) {
        Ok(x) => IntValue::Signed(x),
        Err(_) => IntValue::Unsigned(u),
      }
    }
  })
}
