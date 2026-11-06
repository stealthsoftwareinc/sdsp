//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

/// One record of shares in memory.
#[derive(Clone, Copy, Debug)]
pub struct SharedRecord<'a> {
  pub shares: &'a [u8],
  pub num_shares: usize,
  pub share_size: usize,
}

impl<'a> SharedRecord<'a> {
  #[expect(dead_code, reason = "Completes the shared record API")]
  pub fn len(&self) -> usize {
    self.num_shares
  }

  #[expect(dead_code, reason = "Completes the shared record API")]
  pub fn get(&self, i: usize) -> Option<&'a [u8]> {
    if i >= self.num_shares {
      return None;
    }
    let offset = i * self.share_size;
    Some(&self.shares[offset..][..self.share_size])
  }

  pub fn iter(&self) -> impl Iterator<Item = &'a [u8]> + '_ {
    self.shares.chunks_exact(self.share_size)
  }
}
