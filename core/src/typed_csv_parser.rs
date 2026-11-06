//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use core::{fmt::Display, ops::RangeInclusive, str::FromStr};

use anyhow::{Result, anyhow};
use zeroize::Zeroize;

use crate::{
  data_hash::{DataDigest as _, DataHash, DataHasher},
  raw_csv_parser::RawCsvParser,
  schema::{FieldType, FixedPointFieldType, IntType, IntValue, Schema},
  sharing::SharingScheme,
  zeroizing_vec::ZeroizingVec,
};

#[derive(Clone, Copy, Debug)]
enum Value {
  I8(i8),
  U8(u8),
  I16(i16),
  U16(u16),
  I32(i32),
  U32(u32),
  I64(i64),
  U64(u64),
  I128(i128),
  U128(u128),
  F32(f32),
  F64(f64),
  Text { start: usize, end: usize },
  Blob { start: usize, end: usize },
  Enum(IntValue),
}

impl Zeroize for Value {
  fn zeroize(&mut self) {
    match self {
      Value::I8(x) => x.zeroize(),
      Value::U8(x) => x.zeroize(),
      Value::I16(x) => x.zeroize(),
      Value::U16(x) => x.zeroize(),
      Value::I32(x) => x.zeroize(),
      Value::U32(x) => x.zeroize(),
      Value::I64(x) => x.zeroize(),
      Value::U64(x) => x.zeroize(),
      Value::I128(x) => x.zeroize(),
      Value::U128(x) => x.zeroize(),
      Value::F32(x) => x.zeroize(),
      Value::F64(x) => x.zeroize(),
      Value::Text { start, end } | Value::Blob { start, end } => {
        start.zeroize();
        end.zeroize();
      }
      Value::Enum(IntValue::Signed(x)) => x.zeroize(),
      Value::Enum(IntValue::Unsigned(x)) => x.zeroize(),
    }
  }
}

/// A streaming CSV parser that yields each record with typed fields.
///
/// The input CSV file can have the schema fields in any order, and any
/// extra fields in the CSV file will be ignored.
#[derive(Clone, Debug)]
pub struct TypedCsvParser {
  parser: RawCsvParser,
  schema: Schema,
  field_map: Option<Vec<usize>>,
  blob_buffer: ZeroizingVec<u8>,
  values: ZeroizingVec<Value>,
  hasher: DataHasher,
  eof: bool,
  hash: Option<DataHash>,
  error: Option<String>,
}

#[derive(Clone, Copy, Debug)]
pub struct TypedCsvRecord<'a> {
  text_buffer: &'a str,
  blob_buffer: &'a [u8],
  values: &'a [Value],
  first_line: u64,
  last_line: u64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum TypedCsvField<'a> {
  I8(i8),
  U8(u8),
  I16(i16),
  U16(u16),
  I32(i32),
  U32(u32),
  I64(i64),
  U64(u64),
  I128(i128),
  U128(u128),
  F32(f32),
  F64(f64),
  Text(&'a str),
  Blob(&'a [u8]),
  Enum(IntValue),
}

impl<'a> TypedCsvField<'a> {
  pub fn serialize(
    &self,
    type_: &FieldType,
    scheme: &SharingScheme,
    dst: &mut [u8],
  ) {
    let _ = type_;
    let _ = scheme;
    match *self {
      TypedCsvField::I8(src) => {
        let src = src.to_le_bytes();
        dst.copy_from_slice(&src);
      }
      TypedCsvField::U8(src) => {
        let src = src.to_le_bytes();
        dst.copy_from_slice(&src);
      }
      TypedCsvField::I16(src) => {
        let src = src.to_le_bytes();
        dst.copy_from_slice(&src);
      }
      TypedCsvField::U16(src) => {
        let src = src.to_le_bytes();
        dst.copy_from_slice(&src);
      }
      TypedCsvField::I32(src) => {
        let src = src.to_le_bytes();
        dst.copy_from_slice(&src);
      }
      TypedCsvField::U32(src) => {
        let src = src.to_le_bytes();
        dst.copy_from_slice(&src);
      }
      TypedCsvField::I64(src) => {
        let src = src.to_le_bytes();
        dst.copy_from_slice(&src);
      }
      TypedCsvField::U64(src) => {
        let src = src.to_le_bytes();
        dst.copy_from_slice(&src);
      }
      TypedCsvField::I128(src) => {
        let src = src.to_le_bytes();
        dst.copy_from_slice(&src);
      }
      TypedCsvField::U128(src) => {
        let src = src.to_le_bytes();
        dst.copy_from_slice(&src);
      }
      TypedCsvField::F32(src) => {
        let src = src.to_le_bytes();
        dst.copy_from_slice(&src);
      }
      TypedCsvField::F64(src) => {
        let src = src.to_le_bytes();
        dst.copy_from_slice(&src);
      }
      TypedCsvField::Text(src) => {
        let src = src.as_bytes();
        dst[..src.len()].copy_from_slice(src);
        dst[src.len()..].fill(0);
      }
      TypedCsvField::Blob(src) => {
        dst[..src.len()].copy_from_slice(src);
        dst[src.len()..].fill(0);
      }
      TypedCsvField::Enum(src) => match src {
        IntValue::Signed(src) => {
          let src = src.to_le_bytes();
          dst.copy_from_slice(&src[..dst.len()])
        }
        IntValue::Unsigned(src) => {
          let src = src.to_le_bytes();
          dst.copy_from_slice(&src[..dst.len()])
        }
      },
    }
  }
}

fn parse_scalar<T: FromStr>(raw: &str) -> Result<T>
where
  T::Err: Display,
{
  raw
    .parse()
    .map_err(|e| anyhow!("Cannot parse {raw:?}: {e}"))
}

fn parse_fixed_point(
  raw: &str,
  t: &FixedPointFieldType,
) -> Result<Value> {
  let value = parse_scalar::<f64>(raw)?;
  if !value.is_finite() {
    let e = anyhow!("{value} is not finite");
    return Err(e);
  }
  let scaled = (value * t.scalar as f64).round();
  let bits = (t.type_.size() * 8) as i32;
  let (lo, hi) = if t.type_.is_signed() {
    (-(2f64.powi(bits - 1)), 2f64.powi(bits - 1))
  } else {
    (0.0, 2f64.powi(bits))
  };
  if scaled < lo || scaled >= hi {
    let e = anyhow!(
      "{value} scaled by {} does not fit in {:?}",
      t.scalar,
      t.type_,
    );
    return Err(e);
  }
  Ok(match t.type_ {
    IntType::I8 => Value::I8(scaled as i8),
    IntType::U8 => Value::U8(scaled as u8),
    IntType::I16 => Value::I16(scaled as i16),
    IntType::U16 => Value::U16(scaled as u16),
    IntType::I32 => Value::I32(scaled as i32),
    IntType::U32 => Value::U32(scaled as u32),
    IntType::I64 => Value::I64(scaled as i64),
    IntType::U64 => Value::U64(scaled as u64),
    IntType::I128 => Value::I128(scaled as i128),
    IntType::U128 => Value::U128(scaled as u128),
  })
}

fn parse_field(
  type_: &FieldType,
  raw: &str,
  raw_offset: usize,
  blob_buffer: &mut ZeroizingVec<u8>,
) -> Result<Value> {
  Ok(match type_ {
    FieldType::I8 => Value::I8(parse_scalar(raw)?),
    FieldType::U8 => Value::U8(parse_scalar(raw)?),
    FieldType::I16 => Value::I16(parse_scalar(raw)?),
    FieldType::U16 => Value::U16(parse_scalar(raw)?),
    FieldType::I32 => Value::I32(parse_scalar(raw)?),
    FieldType::U32 => Value::U32(parse_scalar(raw)?),
    FieldType::I64 => Value::I64(parse_scalar(raw)?),
    FieldType::U64 => Value::U64(parse_scalar(raw)?),
    FieldType::I128 => Value::I128(parse_scalar(raw)?),
    FieldType::U128 => Value::U128(parse_scalar(raw)?),
    FieldType::F32 => Value::F32(parse_scalar(raw)?),
    FieldType::F64 => Value::F64(parse_scalar(raw)?),
    FieldType::Enum(t) => match t.values.get(raw) {
      Some(v) => Value::Enum(*v),
      None => {
        let e = anyhow!("Unknown enum value {raw:?}");
        return Err(e);
      }
    },
    FieldType::Text(t) => {
      if raw.len() > t.capacity {
        let e = anyhow!(
          "Text is {} bytes, exceeds capacity {}",
          raw.len(),
          t.capacity,
        );
        return Err(e);
      }
      Value::Text {
        start: raw_offset,
        end: raw_offset + raw.len(),
      }
    }
    FieldType::Blob(t) => {
      if !raw.len().is_multiple_of(2) {
        let e = anyhow!("Hex string has odd length {}", raw.len());
        return Err(e);
      }
      let size = raw.len() / 2;
      if size > t.capacity {
        let e = anyhow!(
          "Blob is {size} bytes, exceeds capacity {}",
          t.capacity,
        );
        return Err(e);
      }
      let start = blob_buffer.len();
      let end = start + size;
      blob_buffer.resize(end, 0);
      hex::decode_to_slice(raw, &mut blob_buffer[start..end])
        .map_err(|e| anyhow!("Cannot parse hex: {e}"))?;
      Value::Blob { start, end }
    }
    FieldType::FixedPoint(t) => parse_fixed_point(raw, t)?,
  })
}

impl<'a> TypedCsvRecord<'a> {
  pub fn len(&self) -> usize {
    self.values.len()
  }

  pub fn get(&self, i: usize) -> Option<TypedCsvField<'a>> {
    Some(match *self.values.get(i)? {
      Value::I8(x) => TypedCsvField::I8(x),
      Value::U8(x) => TypedCsvField::U8(x),
      Value::I16(x) => TypedCsvField::I16(x),
      Value::U16(x) => TypedCsvField::U16(x),
      Value::I32(x) => TypedCsvField::I32(x),
      Value::U32(x) => TypedCsvField::U32(x),
      Value::I64(x) => TypedCsvField::I64(x),
      Value::U64(x) => TypedCsvField::U64(x),
      Value::I128(x) => TypedCsvField::I128(x),
      Value::U128(x) => TypedCsvField::U128(x),
      Value::F32(x) => TypedCsvField::F32(x),
      Value::F64(x) => TypedCsvField::F64(x),
      Value::Text { start, end } => {
        TypedCsvField::Text(&self.text_buffer[start..end])
      }
      Value::Blob { start, end } => {
        TypedCsvField::Blob(&self.blob_buffer[start..end])
      }
      Value::Enum(x) => TypedCsvField::Enum(x),
    })
  }

  #[expect(dead_code, reason = "Completes the typed CSV record API")]
  pub fn iter(&self) -> impl Iterator<Item = TypedCsvField<'a>> + '_ {
    (0..self.len()).map(|i| self.get(i).unwrap())
  }

  #[expect(dead_code, reason = "Completes the typed CSV record API")]
  pub fn lines(&self) -> RangeInclusive<u64> {
    self.first_line..=self.last_line
  }
}

impl TypedCsvParser {
  pub fn new(parser: RawCsvParser, schema: Schema) -> Self {
    Self {
      parser,
      schema,
      field_map: None,
      blob_buffer: ZeroizingVec::new(),
      values: ZeroizingVec::new(),
      hasher: DataHasher::new(),
      eof: false,
      hash: None,
      error: None,
    }
  }

  pub fn schema(&self) -> &Schema {
    &self.schema
  }

  pub fn num_records(&self) -> u64 {
    self.parser.num_records().saturating_sub(1)
  }

  pub fn push_bytes(&mut self, bytes: &[u8]) {
    self.hasher.update(bytes);
    self.parser.push_bytes(bytes);
  }

  pub fn push_eof(&mut self) {
    self.parser.push_eof();
    self.eof = true;
  }

  fn parse_header(&mut self) -> Result<bool> {
    if self.field_map.is_some() {
      return Ok(true);
    }
    let header = match self.parser.pop_record()? {
      Some(x) => x,
      None => return Ok(false),
    };
    let fields = &self.schema.fields;
    let mut field_map = vec![None; fields.len()];
    for (header_i, name) in header.iter().enumerate() {
      let field_i = match fields.iter().position(|f| f.name == name) {
        Some(x) => x,
        None => continue,
      };
      if field_map[field_i].is_some() {
        let e = anyhow!("Duplicate header field: {name:?}");
        return Err(e);
      }
      field_map[field_i] = Some(header_i);
    }
    for (field_i, header_i) in field_map.iter().enumerate() {
      if header_i.is_none() {
        let name = &fields[field_i].name;
        let e = anyhow!("Missing header field: {name:?}");
        return Err(e);
      }
    }
    self.field_map =
      Some(field_map.into_iter().map(Option::unwrap).collect());
    Ok(true)
  }

  /// Parses and returns the next record.
  pub fn pop_record(&mut self) -> Result<Option<TypedCsvRecord<'_>>> {
    if let Some(s) = &self.error {
      return Err(anyhow!("{s}"));
    }
    if !self.parse_header().map_err(|e| {
      let s = format!("{e:#}");
      let e = anyhow!("{s}");
      self.error = Some(s);
      e
    })? {
      if self.eof && self.hash.is_none() {
        self.hash =
          Some(DataHash(self.hasher.clone().finalize().into()));
      }
      return Ok(None);
    }
    self.values.clear();
    self.blob_buffer.clear();
    let record = match self.parser.pop_record() {
      Ok(Some(r)) => r,
      Ok(None) => {
        if self.eof && self.hash.is_none() {
          self.hash =
            Some(DataHash(self.hasher.clone().finalize().into()));
        }
        return Ok(None);
      }
      Err(e) => {
        let s = format!("{e:#}");
        let e = anyhow!("{s}");
        self.error = Some(s);
        return Err(e);
      }
    };
    let lines = record.lines();
    let first_line = *lines.start();
    let last_line = *lines.end();
    let fields = &self.schema.fields;
    let field_map = self.field_map.as_ref().unwrap();
    for (field_i, field) in fields.iter().enumerate() {
      let raw_idx = field_map[field_i];
      let raw = record.get(raw_idx).unwrap();
      let (raw_offset, _) = record.span(raw_idx).unwrap();
      let value = match parse_field(
        &field.type_,
        raw,
        raw_offset,
        &mut self.blob_buffer,
      ) {
        Ok(v) => v,
        Err(e) => {
          let name = &field.name;
          let line = if first_line == last_line {
            format!("{first_line}")
          } else {
            format!("{first_line}-{last_line}")
          };
          let s = format!("Line {line}, field {name:?}: {e:#}");
          let e = anyhow!("{s}");
          self.error = Some(s);
          return Err(e);
        }
      };
      self.values.extend_from_slice(&[value]);
    }
    Ok(Some(TypedCsvRecord {
      text_buffer: record.text(),
      blob_buffer: &self.blob_buffer,
      values: &self.values,
      first_line,
      last_line,
    }))
  }

  /// Parses as many records as possible, throwing them away.
  pub fn validate(&mut self) -> Result<()> {
    while self.pop_record()?.is_some() {}
    Ok(())
  }

  pub fn hash(&self) -> DataHash {
    self
      .hash
      .expect("TypedCsvParser::hash(): Parsing is not done yet")
  }
}
