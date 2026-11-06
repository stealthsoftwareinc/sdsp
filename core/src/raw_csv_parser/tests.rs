//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use super::RawCsvParser;
use crate::util::testing::assert_err;

#[test]
fn eof_only() {
  let mut parser = RawCsvParser::new();
  parser.push_eof();
  assert!(parser.pop_record().unwrap().is_none());
}

#[test]
fn empty_input() {
  let mut parser = RawCsvParser::new();
  parser.push_bytes(b"");
  parser.push_eof();
  assert!(parser.pop_record().unwrap().is_none());
}

#[test]
fn single_field() {
  let mut parser = RawCsvParser::new();
  parser.push_bytes(b"a");
  parser.push_eof();
  {
    let record = parser.pop_record().unwrap().unwrap();
    assert_eq!(record.iter().collect::<Vec<_>>(), ["a"]);
    assert_eq!(record.lines(), 1..=1);
  }
  assert!(parser.pop_record().unwrap().is_none());
}

#[test]
fn single_comma() {
  let mut parser = RawCsvParser::new();
  parser.push_bytes(b",");
  parser.push_eof();
  {
    let record = parser.pop_record().unwrap().unwrap();
    assert_eq!(record.iter().collect::<Vec<_>>(), ["", ""]);
    assert_eq!(record.lines(), 1..=1);
  }
  assert!(parser.pop_record().unwrap().is_none());
}

#[test]
fn trailing_newline() {
  let mut parser = RawCsvParser::new();
  parser.push_bytes(b"a,b,c\n");
  parser.push_eof();
  {
    let record = parser.pop_record().unwrap().unwrap();
    assert_eq!(record.iter().collect::<Vec<_>>(), ["a", "b", "c"]);
    assert_eq!(record.lines(), 1..=1);
  }
  assert!(parser.pop_record().unwrap().is_none());
}

#[test]
fn multiple_trailing_newlines() {
  let mut parser = RawCsvParser::new();
  parser.push_bytes(b"a,b,c\n\n\n");
  parser.push_eof();
  {
    let record = parser.pop_record().unwrap().unwrap();
    assert_eq!(record.iter().collect::<Vec<_>>(), ["a", "b", "c"]);
    assert_eq!(record.lines(), 1..=1);
  }
  assert!(parser.pop_record().unwrap().is_none());
}

#[test]
fn multiple_records() {
  let mut parser = RawCsvParser::new();
  parser.push_bytes(b"a,b\nc,d\ne,f");
  parser.push_eof();
  {
    let record = parser.pop_record().unwrap().unwrap();
    assert_eq!(record.iter().collect::<Vec<_>>(), ["a", "b"]);
    assert_eq!(record.lines(), 1..=1);
  }
  {
    let record = parser.pop_record().unwrap().unwrap();
    assert_eq!(record.iter().collect::<Vec<_>>(), ["c", "d"]);
    assert_eq!(record.lines(), 2..=2);
  }
  {
    let record = parser.pop_record().unwrap().unwrap();
    assert_eq!(record.iter().collect::<Vec<_>>(), ["e", "f"]);
    assert_eq!(record.lines(), 3..=3);
  }
  assert!(parser.pop_record().unwrap().is_none());
}

#[test]
fn quoted_newline() {
  let mut parser = RawCsvParser::new();
  parser.push_bytes(b"a,\"b\nc\"\nd,e");
  parser.push_eof();
  {
    let record = parser.pop_record().unwrap().unwrap();
    assert_eq!(record.iter().collect::<Vec<_>>(), ["a", "b\nc"]);
    assert_eq!(record.lines(), 1..=2);
  }
  {
    let record = parser.pop_record().unwrap().unwrap();
    assert_eq!(record.iter().collect::<Vec<_>>(), ["d", "e"]);
    assert_eq!(record.lines(), 3..=3);
  }
  assert!(parser.pop_record().unwrap().is_none());
}

#[test]
fn split_pushes() {
  let mut parser = RawCsvParser::new();
  parser.push_bytes(b"a,b\nc,");
  {
    let record = parser.pop_record().unwrap().unwrap();
    assert_eq!(record.iter().collect::<Vec<_>>(), ["a", "b"]);
    assert_eq!(record.lines(), 1..=1);
  }
  assert!(parser.pop_record().unwrap().is_none());
  parser.push_bytes(b"d\ne,f\n");
  parser.push_eof();
  {
    let record = parser.pop_record().unwrap().unwrap();
    assert_eq!(record.iter().collect::<Vec<_>>(), ["c", "d"]);
    assert_eq!(record.lines(), 2..=2);
  }
  {
    let record = parser.pop_record().unwrap().unwrap();
    assert_eq!(record.iter().collect::<Vec<_>>(), ["e", "f"]);
    assert_eq!(record.lines(), 3..=3);
  }
  assert!(parser.pop_record().unwrap().is_none());
}

#[test]
fn invalid_utf8_1() {
  let mut parser = RawCsvParser::new();
  parser.push_bytes(b"\xff");
  parser.push_eof();
  assert_err(parser.pop_record(), &["Line 1", "UTF-8"]);
}

#[test]
fn invalid_utf8_2() {
  let mut parser = RawCsvParser::new();
  parser.push_bytes(b"\xff\n\xff");
  parser.push_eof();
  assert_err(parser.pop_record(), &["Line 1", "UTF-8"]);
}
