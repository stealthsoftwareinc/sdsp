//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use core::ops::RangeInclusive;

use anyhow::{Result, anyhow};
use csv_core::{ReadRecordResult, Reader};

use crate::zeroizing_vec::ZeroizingVec;

/// A streaming CSV parser that yields each record with string fields.
#[derive(Clone, Debug)]
pub struct RawCsvParser {
  parser: Reader,
  input: ZeroizingVec<u8>,
  input_i: usize,
  output: ZeroizingVec<u8>,
  output_i: usize,
  ends: Vec<usize>,
  ends_i: usize,
  eof: bool,
  done: bool,
  num_fields: Option<usize>,
  error: Option<String>,
  first_line: u64,
  num_records: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct RawCsvRecord<'a> {
  output: &'a str,
  ends: &'a [usize],
  first_line: u64,
  last_line: u64,
}

impl<'a> RawCsvRecord<'a> {
  pub fn len(&self) -> usize {
    self.ends.len()
  }

  pub fn text(&self) -> &'a str {
    self.output
  }

  pub fn span(&self, i: usize) -> Option<(usize, usize)> {
    let end = *self.ends.get(i)?;
    let start = if i == 0 { 0 } else { self.ends[i - 1] };
    Some((start, end))
  }

  pub fn get(&self, i: usize) -> Option<&'a str> {
    let (start, end) = self.span(i)?;
    Some(&self.output[start..end])
  }

  pub fn iter(&self) -> impl Iterator<Item = &'a str> + '_ {
    (0..self.len()).map(|i| self.get(i).unwrap())
  }

  pub fn lines(&self) -> RangeInclusive<u64> {
    self.first_line..=self.last_line
  }
}

impl RawCsvParser {
  pub fn new() -> Self {
    Self {
      parser: Reader::new(),
      input: ZeroizingVec::new(),
      input_i: 0,
      output: ZeroizingVec::filled(0, 1024),
      output_i: 0,
      ends: vec![0; 16],
      ends_i: 0,
      eof: false,
      done: false,
      num_fields: None,
      error: None,
      first_line: 1,
      num_records: 0,
    }
  }

  pub fn num_records(&self) -> u64 {
    self.num_records
  }

  pub fn push_bytes(&mut self, bytes: &[u8]) {
    assert!(!self.eof, "push_bytes called after push_eof");
    if self.input_i > 0 {
      self.input.drop_front(self.input_i);
      self.input_i = 0;
    }
    self.input.extend_from_slice(bytes);
  }

  pub fn push_eof(&mut self) {
    assert!(!self.eof, "push_eof called after push_eof");
    self.eof = true;
  }

  pub fn pop_record(&mut self) -> Result<Option<RawCsvRecord<'_>>> {
    if let Some(s) = &self.error {
      return Err(anyhow!("{s}"));
    }
    if self.done {
      return Ok(None);
    }
    loop {
      let input = &self.input[self.input_i..];
      if input.is_empty() && !self.eof {
        return Ok(None);
      }
      let (result, input_n, output_n, ends_n) =
        self.parser.read_record(
          input,
          &mut self.output[self.output_i..],
          &mut self.ends[self.ends_i..],
        );
      let last_line = self.parser.line()
        - (input[..input_n].last() == Some(&b'\n')) as u64;
      self.input_i += input_n;
      self.output_i += output_n;
      self.ends_i += ends_n;
      match result {
        ReadRecordResult::InputEmpty => {
          if !self.eof {
            return Ok(None);
          }
          assert!(
            !input.is_empty(),
            "csv-core incorrectly returned InputEmpty after being given an empty input buffer"
          );
        }
        ReadRecordResult::OutputFull => {
          let n = self.output.len().saturating_mul(2);
          if n == self.output.len() {
            let s = "Record too large".to_string();
            let e = anyhow!("{s}");
            self.error = Some(s);
            return Err(e);
          }
          self.output.resize(n, 0);
        }
        ReadRecordResult::OutputEndsFull => {
          let n = self.ends.len().saturating_mul(2);
          if n == self.ends.len() {
            let s = "Record too large".to_string();
            let e = anyhow!("{s}");
            self.error = Some(s);
            return Err(e);
          }
          self.ends.resize(n, 0);
        }
        ReadRecordResult::Record => {
          let n = self.ends_i;
          if let Some(k) = self.num_fields
            && n != k
          {
            let s = format!(
              "Line {last_line}: Record has {n} fields, expected {k}"
            );
            let e = anyhow!("{s}");
            self.error = Some(s);
            return Err(e);
          }
          let total = if n == 0 { 0 } else { self.ends[n - 1] };
          let output = match str::from_utf8(&self.output[..total]) {
            Ok(s) => s,
            Err(e) => {
              let s = format!("Line {last_line}: Invalid UTF-8: {e}");
              let e = anyhow!("{s}");
              self.error = Some(s);
              return Err(e);
            }
          };
          self.output_i = 0;
          self.ends_i = 0;
          self.num_fields = Some(n);
          let first_line = self.first_line;
          self.first_line = self.parser.line();
          self.num_records += 1;
          return Ok(Some(RawCsvRecord {
            output,
            ends: &self.ends[..n],
            first_line,
            last_line,
          }));
        }
        ReadRecordResult::End => {
          self.done = true;
          return Ok(None);
        }
      }
    }
  }
}

impl Default for RawCsvParser {
  fn default() -> Self {
    Self::new()
  }
}

#[cfg(test)]
mod tests;
