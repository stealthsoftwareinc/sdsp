//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

mod bindings;
mod buffered_hmac_rng;
mod cli;
mod data_format;
mod data_hash;
mod data_reader;
mod data_size;
mod data_writer;
mod data_writer_write;
mod detached_ciphertext;
mod detached_decryptor;
mod detached_encryptor;
mod edit_eq;
pub mod error;
mod hmac_rng;
mod inline_ciphertext;
mod keys;
mod passwords;
mod raw_csv_parser;
mod read_data_reader;
mod replay_rng;
mod rng;
mod schema;
mod share_encryptor;
mod share_joiner;
mod share_splitter;
mod shared_csv_combiner;
mod shared_csv_parser;
mod shared_parser;
mod shared_raw_combiner;
mod shared_raw_parser;
mod shared_record;
mod sharing;
mod study;
mod transports;
mod typed_csv_parser;
mod util;
mod write_data_writer;
mod zeroizing_string;
mod zeroizing_vec;

pub use cli::main;
pub use util::argv0;

#[cfg(feature = "fips")]
const BUILD_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "-fips");
#[cfg(not(feature = "fips"))]
const BUILD_VERSION: &str = env!("CARGO_PKG_VERSION");
