//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

fn main() {
  if let Err(e) = sdsp::main() {
    eprintln!("{}: Error: {e:#}.", sdsp::argv0());
    std::process::exit(1);
  }
}
