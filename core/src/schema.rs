//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{edit_eq::EditEq, util::de_err};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IntType {
  I8,
  U8,
  I16,
  U16,
  I32,
  U32,
  I64,
  U64,
  I128,
  U128,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnumFieldType {
  #[serde(rename = "type")]
  pub type_: IntType,
  pub values: BTreeMap<String, IntValue>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IntValue {
  Signed(i128),
  Unsigned(u128),
}

impl IntValue {
  fn from_i128(x: i128) -> Self {
    Self::Signed(x)
  }

  fn from_u128(x: u128) -> Self {
    match i128::try_from(x) {
      Ok(x) => Self::Signed(x),
      Err(_) => Self::Unsigned(x),
    }
  }
}

impl Serialize for IntValue {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    const SAFE_INT_MAX: i128 = 1i128 << 53;
    match *self {
      Self::Signed(x)
        if (-SAFE_INT_MAX..=SAFE_INT_MAX).contains(&x) =>
      {
        s.serialize_i64(x as i64)
      }
      Self::Signed(x) => s.collect_str(&x),
      Self::Unsigned(x) => s.collect_str(&x),
    }
  }
}

impl<'de> Deserialize<'de> for IntValue {
  fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    match serde_json::Value::deserialize(d)? {
      serde_json::Value::Number(x) => {
        if let Some(x) = x.as_i64() {
          Ok(Self::from_i128(x as i128))
        } else if let Some(x) = x.as_u64() {
          Ok(Self::from_i128(x as i128))
        } else {
          Err(de_err!("Expected integer, got {x}"))
        }
      }
      serde_json::Value::String(x) => {
        if x.starts_with('-') {
          x.parse::<i128>()
            .map(Self::from_i128)
            .map_err(|e| de_err!("Cannot parse {x:?} as integer: {e}"))
        } else {
          x.parse::<u128>()
            .map(Self::from_u128)
            .map_err(|e| de_err!("Cannot parse {x:?} as integer: {e}"))
        }
      }
      _ => Err(de_err!("Expected integer or string")),
    }
  }
}

impl IntType {
  pub fn size(&self) -> usize {
    match self {
      Self::I8 => 1,
      Self::U8 => 1,
      Self::I16 => 2,
      Self::U16 => 2,
      Self::I32 => 4,
      Self::U32 => 4,
      Self::I64 => 8,
      Self::U64 => 8,
      Self::I128 => 16,
      Self::U128 => 16,
    }
  }

  pub fn is_signed(&self) -> bool {
    match self {
      Self::I8 => true,
      Self::U8 => false,
      Self::I16 => true,
      Self::U16 => false,
      Self::I32 => true,
      Self::U32 => false,
      Self::I64 => true,
      Self::U64 => false,
      Self::I128 => true,
      Self::U128 => false,
    }
  }

  fn can_represent(&self, x: IntValue) -> bool {
    let x = match x {
      IntValue::Signed(x) => x,
      IntValue::Unsigned(_) => return matches!(self, Self::U128),
    };
    match self {
      Self::I8 => i8::try_from(x).is_ok(),
      Self::U8 => u8::try_from(x).is_ok(),
      Self::I16 => i16::try_from(x).is_ok(),
      Self::U16 => u16::try_from(x).is_ok(),
      Self::I32 => i32::try_from(x).is_ok(),
      Self::U32 => u32::try_from(x).is_ok(),
      Self::I64 => i64::try_from(x).is_ok(),
      Self::U64 => u64::try_from(x).is_ok(),
      Self::I128 => true,
      Self::U128 => x >= 0,
    }
  }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TextFieldType {
  pub capacity: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobFieldType {
  pub capacity: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixedPointFieldType {
  #[serde(rename = "type")]
  pub type_: IntType,
  pub scalar: u128,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FieldType {
  I8,
  U8,
  I16,
  U16,
  I32,
  U32,
  I64,
  U64,
  I128,
  U128,
  F32,
  F64,
  Enum(EnumFieldType),
  Text(TextFieldType),
  Blob(BlobFieldType),
  FixedPoint(FixedPointFieldType),
}

impl FieldType {
  pub fn size(&self) -> usize {
    match self {
      Self::I8 => 1,
      Self::U8 => 1,
      Self::I16 => 2,
      Self::U16 => 2,
      Self::I32 => 4,
      Self::U32 => 4,
      Self::I64 => 8,
      Self::U64 => 8,
      Self::I128 => 16,
      Self::U128 => 16,
      Self::F32 => 4,
      Self::F64 => 8,
      Self::Enum(t) => t.type_.size(),
      Self::Text(t) => t.capacity,
      Self::Blob(t) => t.capacity,
      Self::FixedPoint(t) => t.type_.size(),
    }
  }
}

fn validate_field_type(type_: &FieldType) -> Result<(), String> {
  match type_ {
    FieldType::Enum(t) => {
      if t.values.is_empty() {
        return Err(".values must be non-empty".into());
      }
      let mut seen = HashSet::new();
      for (name, value) in &t.values {
        if !t.type_.can_represent(*value) {
          return Err(format!(
            ".values[{name:?}] does not fit in {:?}",
            t.type_,
          ));
        }
        if !seen.insert(*value) {
          return Err(format!(
            ".values[{name:?}] duplicates a previous enum value"
          ));
        }
      }
    }
    FieldType::Text(t) => {
      if t.capacity == 0 {
        return Err(".capacity must be positive".into());
      }
    }
    FieldType::Blob(t) => {
      if t.capacity == 0 {
        return Err(".capacity must be positive".into());
      }
    }
    FieldType::FixedPoint(t) if t.scalar == 0 => {
      return Err(".scalar must be positive".into());
    }
    _ => {}
  }
  Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
  pub name: String,
  #[serde(rename = "type")]
  pub type_: FieldType,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Schema {
  pub name: String,
  pub fields: Vec<Field>,
}

impl Schema {
  pub fn name(&self) -> &str {
    &self.name
  }

  pub fn with_name(mut self, name: &str) -> Self {
    self.name.replace_range(.., name);
    self
  }
}

impl EditEq<Schema> for Schema {
  fn edit_eq(&self, other: &Self) -> bool {
    self == other
  }
}

impl Serialize for Schema {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    Schema::serialize(self, s)
  }
}

impl<'de> Deserialize<'de> for Schema {
  fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let schema = Schema::deserialize(d)?;
    if schema.fields.is_empty() {
      return Err(de_err!(".fields must be non-empty"));
    }
    let mut seen = HashSet::new();
    for field in &schema.fields {
      let name = &field.name;
      if !seen.insert(name) {
        return Err(de_err!("Field {name:?} appears more than once"));
      }
      validate_field_type(&field.type_)
        .map_err(|e| de_err!("Field {name:?}: {e}"))?;
    }
    Ok(schema)
  }
}
