//
// Copyright 2025-2026 Stealth Software Technologies, Inc.
// SPDX-License-Identifier: Apache-2.0
//

use core::{
  cmp::Ordering,
  fmt,
  fmt::Display,
  hash::{Hash, Hasher},
};
use std::{
  ffi::OsStr,
  fs::File,
  io::{BufRead as _, Read as _},
  path::Path,
};

use anyhow::{Context as _, Result, anyhow};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::ed25519::signature::{Signer, Verifier};
use hpke::{
  Deserializable as _, OpModeR, OpModeS, Serializable as _,
  aead::{AeadCtxR, AeadCtxS, AeadTag},
  generic_array::typenum::Unsigned as _,
  kem::Kem as _,
};
use num_traits::{CheckedAdd, NumCast, Unsigned};
use serde::{
  Deserialize, Deserializer, Serialize, Serializer, de::Error as _,
};
use zeroize::Zeroizing;

use crate::{
  passwords::{check_password_conformance, check_password_strength},
  rng::Rng,
  util::{argv0, de_err, read_json_file, write_file},
  zeroizing_string::ZeroizingString,
  zeroizing_vec::ZeroizingVec,
};

const SIG_CONTEXT: &[u8] = b"sdsp_v1_sig";
const SIG_CONTEXT_LEN_U8: u8 = {
  assert!(SIG_CONTEXT.len() <= u8::MAX as usize);
  SIG_CONTEXT.len() as u8
};

const ENC_CONTEXT: &[u8] = b"sdsp_v1_enc";

type RawSigPublicKey = [u8; ed25519_dalek::PUBLIC_KEY_LENGTH];
type RawSigSecretKey = [u8; ed25519_dalek::SECRET_KEY_LENGTH];
type RawSignature = [u8; ed25519_dalek::SIGNATURE_LENGTH];

const JWK_SIG_KTY: &str = "OKP";
const JWK_SIG_CRV: &str = "Ed25519";
const JWK_SIG_ALG: &str = "EdDSA";

#[cfg(feature = "fips")]
mod hpke_suite {
  use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

  pub type HpkeKem = hpke::kem::DhP256HkdfSha256;
  pub type HpkeKdf = hpke::kdf::HkdfSha256;
  pub type HpkeAead = hpke::aead::AesGcm128;
  pub type RawEncPublicKey = [u8; 65];
  pub type RawEncSecretKey = [u8; 32];
  pub const ENCAPSULATED_KEY_SIZE: usize = 65;
  pub const JWK_ENC_KTY: &str = "EC";
  pub const JWK_ENC_CRV: &str = "P-256";
  pub const JWK_ENC_ALG: &str = "HPKE-0";

  pub fn enc_pk_to_xy(pk_bytes: &[u8]) -> (String, Option<String>) {
    // SEC1 uncompressed: 0x04 || X(32) || Y(32).
    (
      URL_SAFE_NO_PAD.encode(&pk_bytes[1..33]),
      Some(URL_SAFE_NO_PAD.encode(&pk_bytes[33..65])),
    )
  }

  pub fn xy_to_enc_pk_bytes(
    x: &[u8],
    y: Option<&[u8]>,
  ) -> Result<RawEncPublicKey, &'static str> {
    let y = y.ok_or("Missing y")?;
    if x.len() != 32 || y.len() != 32 {
      return Err("Invalid x or y length");
    }
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..33].copy_from_slice(x);
    out[33..65].copy_from_slice(y);
    Ok(out)
  }
}

#[cfg(not(feature = "fips"))]
mod hpke_suite {
  use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

  pub type HpkeKem = hpke::kem::X25519HkdfSha256;
  pub type HpkeKdf = hpke::kdf::HkdfSha256;
  pub type HpkeAead = hpke::aead::ChaCha20Poly1305;
  pub type RawEncPublicKey = [u8; 32];
  pub type RawEncSecretKey = [u8; 32];
  pub const ENCAPSULATED_KEY_SIZE: usize = 32;
  pub const JWK_ENC_KTY: &str = "OKP";
  pub const JWK_ENC_CRV: &str = "X25519";
  pub const JWK_ENC_ALG: &str = "HPKE-4";

  pub fn enc_pk_to_xy(pk_bytes: &[u8]) -> (String, Option<String>) {
    (URL_SAFE_NO_PAD.encode(pk_bytes), None)
  }

  pub fn xy_to_enc_pk_bytes(
    x: &[u8],
    y: Option<&[u8]>,
  ) -> Result<RawEncPublicKey, &'static str> {
    if y.is_some() {
      return Err("Unexpected y");
    }
    x.try_into().map_err(|_| "Invalid x length")
  }
}

pub use hpke_suite::ENCAPSULATED_KEY_SIZE;
use hpke_suite::{
  HpkeAead, HpkeKdf, HpkeKem, JWK_ENC_ALG, JWK_ENC_CRV, JWK_ENC_KTY,
  RawEncPublicKey, RawEncSecretKey,
};

type HpkePublicKey = <HpkeKem as hpke::kem::Kem>::PublicKey;
type HpkePrivateKey = <HpkeKem as hpke::kem::Kem>::PrivateKey;

pub type EncapsulatedKey = [u8; ENCAPSULATED_KEY_SIZE];
pub(crate) const AEAD_TAG_SIZE: usize =
  <AeadTag<HpkeAead> as hpke::Serializable>::OutputSize::USIZE;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigPublicKey(ed25519_dalek::VerifyingKey);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
  sig_pk: SigPublicKey,
  enc_pk: HpkePublicKey,
}

struct InnerSecretKey {
  sig_sk: ed25519_dalek::SigningKey,
  enc_sk: HpkePrivateKey,
  pk: PublicKey,
}

pub struct SecretKey(InnerSecretKey);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature(ed25519_dalek::Signature);

pub struct Encryptor(AeadCtxS<HpkeAead, HpkeKdf, HpkeKem>);

pub struct Decryptor(AeadCtxR<HpkeAead, HpkeKdf, HpkeKem>);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Jwk {
  kty: String,
  crv: String,
  #[serde(rename = "use")]
  use_: String,
  alg: String,
  x: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  y: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  d: Option<ZeroizingString>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Jwks {
  keys: Vec<Jwk>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Jwe {
  protected: String,
  encrypted_key: String,
  iv: String,
  ciphertext: String,
  tag: String,
}

#[cfg(not(feature = "fips"))]
mod jwe_suite {
  use anyhow::{Context as _, Result, anyhow};
  use argon2::Argon2;
  use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
  use chacha20poly1305::{
    AeadInPlace as _, ChaCha20Poly1305, KeyInit as _,
  };
  use rand::TryRng as _;
  use serde::{Deserialize, Serialize};
  use zeroize::Zeroizing;

  use super::Jwe;
  use crate::{rng::Rng, zeroizing_vec::ZeroizingVec};

  const ALG: &str = "Argon2id+C20PKW";
  const ENC: &str = "C20P";

  const SALT_SIZE: usize = argon2::RECOMMENDED_SALT_LEN;
  const MIN_SALT_SIZE: usize = argon2::MIN_SALT_LEN;
  const MAX_SALT_SIZE: usize = {
    let a: usize = 64;
    let b = argon2::MAX_SALT_LEN;
    if a < b { a } else { b }
  };

  const KW_NONCE_SIZE: usize = 12;
  const KW_TAG_SIZE: usize = 16;
  const WRAPPED_CEK_SIZE: usize = 32;

  const MIN_P: u32 = argon2::Params::MIN_P_COST;
  const MAX_P: u32 = {
    let a: u32 = 4;
    let b = argon2::Params::MAX_P_COST;
    if a < b { a } else { b }
  };

  const MIN_M: u32 = argon2::Params::MIN_M_COST;
  const MAX_M: u32 = {
    let a: u32 = 65_536;
    let b = argon2::Params::MAX_M_COST;
    if a < b { a } else { b }
  };

  const MIN_T: u32 = argon2::Params::MIN_T_COST;
  const MAX_T: u32 = {
    let a: u32 = 10;
    let b = argon2::Params::MAX_T_COST;
    if a < b { a } else { b }
  };

  /// The JWE protected header.
  #[derive(Deserialize, Serialize)]
  #[serde(deny_unknown_fields)]
  struct JweProtected {
    alg: String,
    enc: String,
    salt: String,
    p: u32,
    m: u32,
    t: u32,
    iv: String,
    tag: String,
  }

  fn encrypt_with_cek(
    rng: &mut Rng,
    cek: &[u8; 32],
    protected: String,
    encrypted_key: String,
    mut plaintext: ZeroizingVec<u8>,
  ) -> Result<Jwe> {
    let cipher = ChaCha20Poly1305::new(cek.into());
    let mut nonce = [0u8; 12];
    rng.try_fill_bytes(&mut nonce)?;
    let tag = cipher
      .encrypt_in_place_detached(
        (&nonce).into(),
        protected.as_bytes(),
        &mut plaintext,
      )
      .context("Error encrypting secret key")?;
    Ok(Jwe {
      protected,
      encrypted_key,
      iv: URL_SAFE_NO_PAD.encode(nonce),
      ciphertext: URL_SAFE_NO_PAD.encode(&*plaintext),
      tag: URL_SAFE_NO_PAD.encode(tag),
    })
  }

  fn decrypt_with_cek(
    jwe: Jwe,
    cek: &[u8; 32],
  ) -> Result<ZeroizingVec<u8>> {
    let nonce = URL_SAFE_NO_PAD
      .decode(&jwe.iv)
      .context("Error decoding JWE iv")?;
    if nonce.len() != 12 {
      Err(anyhow!("Invalid secret key JWE nonce size"))?;
    }
    let ciphertext = URL_SAFE_NO_PAD
      .decode(&jwe.ciphertext)
      .context("Error decoding JWE ciphertext")?;
    let mut ciphertext = ZeroizingVec::from_vec(ciphertext);
    let tag = URL_SAFE_NO_PAD
      .decode(&jwe.tag)
      .context("Error decoding JWE tag")?;
    if tag.len() != 16 {
      Err(anyhow!("Invalid secret key JWE tag size"))?;
    }
    let cipher = ChaCha20Poly1305::new(cek.into());
    cipher
      .decrypt_in_place_detached(
        nonce.as_slice().into(),
        jwe.protected.as_bytes(),
        &mut ciphertext,
        tag.as_slice().into(),
      )
      .context("Error decrypting secret key")?;
    Ok(ciphertext)
  }

  pub fn encrypt(
    password: &str,
    plaintext: ZeroizingVec<u8>,
  ) -> Result<Jwe> {
    let mut rng = Rng::new()?;
    let params = argon2::Params::default();
    let argon2 = Argon2::new(
      argon2::Algorithm::Argon2id,
      argon2::Version::V0x13,
      params,
    );
    let mut salt = [0u8; SALT_SIZE];
    rng.try_fill_bytes(&mut salt)?;
    let mut kek = Zeroizing::new([0u8; 32]);
    argon2
      .hash_password_into(password.as_bytes(), &salt, &mut *kek)
      .map_err(|e| anyhow!("{e}").context("Error hashing password"))?;
    let mut cek = Zeroizing::new([0u8; 32]);
    rng.try_fill_bytes(&mut *cek)?;
    let mut iv = [0u8; KW_NONCE_SIZE];
    rng.try_fill_bytes(&mut iv)?;
    let mut wrapped_cek = Zeroizing::new(*cek);
    let tag = ChaCha20Poly1305::new((&*kek).into())
      .encrypt_in_place_detached((&iv).into(), &[], &mut *wrapped_cek)
      .map_err(|e| anyhow!("{e}").context("Error wrapping CEK"))?;
    let protected = JweProtected {
      alg: ALG.into(),
      enc: ENC.into(),
      salt: URL_SAFE_NO_PAD.encode(salt),
      p: argon2.params().p_cost(),
      m: argon2.params().m_cost(),
      t: argon2.params().t_cost(),
      iv: URL_SAFE_NO_PAD.encode(iv),
      tag: URL_SAFE_NO_PAD.encode(tag),
    };
    let protected = serde_json::to_string(&protected)?;
    let protected = URL_SAFE_NO_PAD.encode(protected);
    let encrypted_key = URL_SAFE_NO_PAD.encode(wrapped_cek.as_slice());
    encrypt_with_cek(
      &mut rng,
      &cek,
      protected,
      encrypted_key,
      plaintext,
    )
  }

  pub fn decrypt(jwe: Jwe, password: &str) -> Result<ZeroizingVec<u8>> {
    let protected = URL_SAFE_NO_PAD
      .decode(&jwe.protected)
      .context("Error decoding JWE protected header")?;
    let protected: JweProtected = serde_json::from_slice(&protected)
      .context("Error parsing JWE protected header")?;
    if protected.alg != ALG {
      return Err(anyhow!("Unsupported JWE alg"));
    }
    if protected.enc != ENC {
      return Err(anyhow!("Unsupported JWE enc"));
    }
    if protected.p < MIN_P || protected.m < MIN_M || protected.t < MIN_T
    {
      Err(anyhow!("Argon2id parameters below minimums"))?;
    }
    if protected.p > MAX_P || protected.m > MAX_M || protected.t > MAX_T
    {
      Err(anyhow!("Argon2id parameters above maximums"))?;
    }
    let salt = URL_SAFE_NO_PAD
      .decode(&protected.salt)
      .context("Error decoding salt")?;
    if salt.len() < MIN_SALT_SIZE {
      Err(anyhow!("Salt size below minimum"))?;
    }
    if salt.len() > MAX_SALT_SIZE {
      Err(anyhow!("Salt size above maximum"))?;
    }
    let iv = URL_SAFE_NO_PAD
      .decode(&protected.iv)
      .context("Error decoding iv")?;
    if iv.len() != KW_NONCE_SIZE {
      Err(anyhow!("Invalid iv size"))?;
    }
    let tag = URL_SAFE_NO_PAD
      .decode(&protected.tag)
      .context("Error decoding tag")?;
    if tag.len() != KW_TAG_SIZE {
      Err(anyhow!("Invalid tag size"))?;
    }
    let wrapped_cek = URL_SAFE_NO_PAD
      .decode(&jwe.encrypted_key)
      .context("Error decoding encrypted_key")?;
    if wrapped_cek.len() != WRAPPED_CEK_SIZE {
      Err(anyhow!("Invalid encrypted_key size"))?;
    }
    let params =
      argon2::Params::new(protected.m, protected.t, protected.p, None)
        .map_err(|e| anyhow!(e).context("Invalid argon2 params"))?;
    let argon2 = Argon2::new(
      argon2::Algorithm::Argon2id,
      argon2::Version::V0x13,
      params,
    );
    let mut kek = Zeroizing::new([0u8; 32]);
    argon2
      .hash_password_into(password.as_bytes(), &salt, &mut *kek)
      .map_err(|e| anyhow!(e).context("Error hashing password"))?;
    let mut cek = Zeroizing::new([0u8; 32]);
    cek.copy_from_slice(&wrapped_cek);
    ChaCha20Poly1305::new((&*kek).into())
      .decrypt_in_place_detached(
        iv.as_slice().into(),
        &[],
        &mut *cek,
        tag.as_slice().into(),
      )
      .map_err(|e| anyhow!("{e}").context("Error unwrapping CEK"))?;
    decrypt_with_cek(jwe, &cek)
  }
}

#[cfg(feature = "fips")]
mod jwe_suite {
  use aes_gcm::{AeadInPlace as _, Aes256Gcm, KeyInit as _};
  use aes_kw::{KeyInit as _, KwAes256};
  use anyhow::{Context as _, Result, anyhow};
  use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
  use rand::TryRng as _;
  use serde::{Deserialize, Serialize};
  use zeroize::Zeroizing;

  use super::Jwe;
  use crate::{rng::Rng, zeroizing_vec::ZeroizingVec};

  const ALG: &str = "PBES2-HS512+A256KW";
  const ENC: &str = "A256GCM";

  const SALT_SIZE: usize = 16;
  const MIN_SALT_SIZE: usize = 8;
  const MAX_SALT_SIZE: usize = 64;

  const WRAPPED_CEK_SIZE: usize = 40;
  const PBKDF2_ITERATIONS: u32 = 210_000;
  const MIN_PBKDF2_ITERATIONS: u32 = 100_000;
  const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;

  /// The JWE protected header.
  #[derive(Deserialize, Serialize)]
  #[serde(deny_unknown_fields)]
  struct JweProtected {
    alg: String,
    enc: String,
    p2s: String,
    p2c: u32,
  }

  fn derive_kek(
    password: &str,
    salt_input: &[u8],
    iterations: u32,
    kek: &mut [u8; 32],
  ) {
    let mut salt = Vec::with_capacity(ALG.len() + 1 + salt_input.len());
    salt.extend_from_slice(ALG.as_bytes());
    salt.push(0);
    salt.extend_from_slice(salt_input);
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(
      password.as_bytes(),
      &salt,
      iterations,
      kek,
    );
  }

  fn encrypt_with_cek(
    rng: &mut Rng,
    cek: &[u8; 32],
    protected: String,
    encrypted_key: String,
    mut plaintext: ZeroizingVec<u8>,
  ) -> Result<Jwe> {
    let cipher = Aes256Gcm::new(cek.into());
    let mut nonce = [0u8; 12];
    rng.try_fill_bytes(&mut nonce)?;
    let tag = cipher
      .encrypt_in_place_detached(
        (&nonce).into(),
        protected.as_bytes(),
        &mut plaintext,
      )
      .context("Error encrypting secret key")?;
    Ok(Jwe {
      protected,
      encrypted_key,
      iv: URL_SAFE_NO_PAD.encode(nonce),
      ciphertext: URL_SAFE_NO_PAD.encode(&*plaintext),
      tag: URL_SAFE_NO_PAD.encode(tag),
    })
  }

  fn decrypt_with_cek(
    jwe: Jwe,
    cek: &[u8; 32],
  ) -> Result<ZeroizingVec<u8>> {
    let nonce = URL_SAFE_NO_PAD
      .decode(&jwe.iv)
      .context("Error decoding JWE iv")?;
    if nonce.len() != 12 {
      Err(anyhow!("Invalid secret key JWE nonce size"))?;
    }
    let ciphertext = URL_SAFE_NO_PAD
      .decode(&jwe.ciphertext)
      .context("Error decoding JWE ciphertext")?;
    let mut ciphertext = ZeroizingVec::from_vec(ciphertext);
    let tag = URL_SAFE_NO_PAD
      .decode(&jwe.tag)
      .context("Error decoding JWE tag")?;
    if tag.len() != 16 {
      Err(anyhow!("Invalid secret key JWE tag size"))?;
    }
    let cipher = Aes256Gcm::new(cek.into());
    cipher
      .decrypt_in_place_detached(
        nonce.as_slice().into(),
        jwe.protected.as_bytes(),
        &mut ciphertext,
        tag.as_slice().into(),
      )
      .context("Error decrypting secret key")?;
    Ok(ciphertext)
  }

  pub fn encrypt(
    password: &str,
    plaintext: ZeroizingVec<u8>,
  ) -> Result<Jwe> {
    let mut rng = Rng::new()?;
    let mut salt = [0u8; SALT_SIZE];
    rng.try_fill_bytes(&mut salt)?;
    let mut kek = Zeroizing::new([0u8; 32]);
    derive_kek(password, &salt, PBKDF2_ITERATIONS, &mut kek);
    let mut cek = Zeroizing::new([0u8; 32]);
    rng.try_fill_bytes(&mut *cek)?;
    let mut wrapped_cek = Zeroizing::new([0u8; WRAPPED_CEK_SIZE]);
    KwAes256::new((&*kek).into())
      .wrap_key(&*cek, &mut *wrapped_cek)
      .map_err(|e| anyhow!("{e}").context("Error wrapping CEK"))?;
    let encrypted_key = URL_SAFE_NO_PAD.encode(wrapped_cek.as_slice());
    let protected = JweProtected {
      alg: ALG.into(),
      enc: ENC.into(),
      p2s: URL_SAFE_NO_PAD.encode(salt),
      p2c: PBKDF2_ITERATIONS,
    };
    let protected = serde_json::to_string(&protected)?;
    let protected = URL_SAFE_NO_PAD.encode(protected);
    encrypt_with_cek(
      &mut rng,
      &cek,
      protected,
      encrypted_key,
      plaintext,
    )
  }

  pub fn decrypt(jwe: Jwe, password: &str) -> Result<ZeroizingVec<u8>> {
    let protected = URL_SAFE_NO_PAD
      .decode(&jwe.protected)
      .context("Error decoding JWE protected header")?;
    let protected: JweProtected = serde_json::from_slice(&protected)
      .context("Error parsing JWE protected header")?;
    if protected.alg != ALG {
      return Err(anyhow!("Unsupported JWE alg"));
    }
    if protected.enc != ENC {
      return Err(anyhow!("Unsupported JWE enc"));
    }
    if protected.p2c < MIN_PBKDF2_ITERATIONS {
      Err(anyhow!("PBKDF2 iterations below minimum"))?;
    }
    if protected.p2c > MAX_PBKDF2_ITERATIONS {
      Err(anyhow!("PBKDF2 iterations above maximum"))?;
    }
    let salt = URL_SAFE_NO_PAD
      .decode(&protected.p2s)
      .context("Error decoding p2s")?;
    if salt.len() < MIN_SALT_SIZE {
      Err(anyhow!("Salt size below minimum"))?;
    }
    if salt.len() > MAX_SALT_SIZE {
      Err(anyhow!("Salt size above maximum"))?;
    }
    let wrapped_cek = URL_SAFE_NO_PAD
      .decode(&jwe.encrypted_key)
      .context("Error decoding encrypted_key")?;
    if wrapped_cek.len() != WRAPPED_CEK_SIZE {
      Err(anyhow!("Invalid encrypted_key size"))?;
    }
    let mut kek = Zeroizing::new([0u8; 32]);
    derive_kek(password, &salt, protected.p2c, &mut kek);
    let mut cek = Zeroizing::new([0u8; 32]);
    KwAes256::new((&*kek).into())
      .unwrap_key(&wrapped_cek, &mut *cek)
      .map_err(|e| anyhow!("{e}").context("Error unwrapping CEK"))?;
    decrypt_with_cek(jwe, &cek)
  }
}

impl Hash for SigPublicKey {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.0.to_bytes().hash(state);
  }
}

impl Ord for SigPublicKey {
  fn cmp(&self, other: &Self) -> Ordering {
    self.0.to_bytes().cmp(&other.0.to_bytes())
  }
}

impl PartialOrd for SigPublicKey {
  fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
    Some(self.cmp(other))
  }
}

impl Encryptor {
  /// Returns how big a ciphertext will be.
  pub fn ciphertext_size<T>(plaintext_size: T) -> Result<T>
  where
    T: Unsigned + NumCast + CheckedAdd,
  {
    let overflow =
      || anyhow!("Encryptor::ciphertext_size(): Integer overflow");
    let n = T::from(AEAD_TAG_SIZE);
    let n = n.ok_or_else(overflow)?;
    let n = n.checked_add(&plaintext_size);
    let n = n.ok_or_else(overflow)?;
    Ok(n)
  }

  /// Encrypts `plaintext`, appending to `ciphertext`.
  pub fn encrypt_onto(
    &mut self,
    plaintext: &[u8],
    ciphertext: &mut Vec<u8>,
  ) -> Result<()> {
    let n = ciphertext.len();
    ciphertext.extend_from_slice(plaintext);
    let tag = self.0.seal_in_place_detached(&mut ciphertext[n..], &[]);
    let tag = match tag {
      Ok(tag) => tag,
      Err(e) => {
        ciphertext.truncate(n);
        return Err(anyhow!("{e}"))
          .context("Encryptor::encrypt_onto()");
      }
    };
    ciphertext.extend_from_slice(&tag.to_bytes());
    Ok(())
  }

  /// Encrypts `plaintext` and returns the ciphertext.
  pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut ciphertext = Vec::new();
    self.encrypt_onto(plaintext, &mut ciphertext)?;
    Ok(ciphertext)
  }
}

impl Decryptor {
  /// Decrypts `ciphertext`, appending to `plaintext`.
  pub fn decrypt_onto(
    &mut self,
    ciphertext: &[u8],
    plaintext: &mut ZeroizingVec<u8>,
  ) -> Result<()> {
    let func = "Decryptor::decrypt_onto()";
    let plaintext_size = ciphertext
      .len()
      .checked_sub(AEAD_TAG_SIZE)
      .ok_or_else(|| anyhow!("Ciphertext too short").context(func))?;
    let (ciphertext, tag) = ciphertext.split_at(plaintext_size);
    let tag = AeadTag::<HpkeAead>::from_bytes(tag)
      .map_err(|e| anyhow!("{e}").context(func))?;
    let n = plaintext.len();
    plaintext.extend_from_slice(ciphertext);
    if let Err(e) =
      self
        .0
        .open_in_place_detached(&mut plaintext[n..], &[], &tag)
    {
      plaintext.truncate(n);
      return Err(anyhow!("{e}")).context(func);
    }
    Ok(())
  }

  /// Decrypts `ciphertext` and returns the plaintext.
  pub fn decrypt(
    &mut self,
    ciphertext: &[u8],
  ) -> Result<ZeroizingVec<u8>> {
    let mut plaintext = ZeroizingVec::new();
    self.decrypt_onto(ciphertext, &mut plaintext)?;
    Ok(plaintext)
  }
}

impl SecretKey {
  pub fn generate(rng: &mut Rng) -> Result<Self> {
    let sig_sk = ed25519_dalek::SigningKey::generate(&mut *rng);
    let sig_pk = SigPublicKey(sig_sk.verifying_key());
    let (enc_sk, enc_pk) = HpkeKem::gen_keypair(rng);
    let pk = PublicKey { sig_pk, enc_pk };
    Ok(Self(InnerSecretKey { sig_sk, enc_sk, pk }))
  }

  pub fn pk(&self) -> &PublicKey {
    &self.0.pk
  }

  pub fn sig_pk(&self) -> &SigPublicKey {
    &self.0.pk.sig_pk
  }

  pub fn sign(&self, message: &[u8]) -> Result<Signature> {
    let mut m = Vec::new();
    m.push(SIG_CONTEXT_LEN_U8);
    m.extend_from_slice(SIG_CONTEXT);
    m.extend_from_slice(message);
    Ok(Signature(
      self
        .0
        .sig_sk
        .try_sign(&m)
        .context("Failed to create signature")?,
    ))
  }

  pub fn decryptor(
    &self,
    encapsulated_key: &EncapsulatedKey,
  ) -> Result<Decryptor> {
    let encapsulated_key =
      <HpkeKem as hpke::kem::Kem>::EncappedKey::from_bytes(
        encapsulated_key,
      )
      .map_err(|e| {
        anyhow!("{e}").context("Invalid encapsulated key")
      })?;
    let decryptor = hpke::setup_receiver::<HpkeAead, HpkeKdf, HpkeKem>(
      &OpModeR::Base,
      &self.0.enc_sk,
      &encapsulated_key,
      ENC_CONTEXT,
    )
    .map_err(|e| {
      anyhow!("{e}").context("Failed to create decryptor")
    })?;
    let decryptor = Decryptor(decryptor);
    Ok(decryptor)
  }

  pub fn to_string(
    &self,
    password: Option<&str>,
  ) -> Result<ZeroizingString> {
    if let Some(password) = password {
      check_password_conformance(password)?;
    }
    let mut plaintext = ZeroizingVec::new();
    serde_json::to_writer(&mut plaintext, &self.0)
      .context("Error serializing secret key")?;
    if let Some(password) = password {
      let jwe = jwe_suite::encrypt(password, plaintext)?;
      Ok(ZeroizingString::from_string(serde_json::to_string(&jwe)?))
    } else {
      Ok(ZeroizingString::from_string(String::from_utf8(
        plaintext.into_vec(),
      )?))
    }
  }

  pub fn to_file(
    &self,
    path: impl AsRef<Path>,
    password: Option<&str>,
  ) -> Result<()> {
    let path = path.as_ref();
    let content = self.to_string(password)?;
    write_file(path, content, Some(0o600))?;
    Ok(())
  }

  pub fn from_jwe(jwe: Jwe, password: &str) -> Result<Self> {
    let plaintext = jwe_suite::decrypt(jwe, password)?;
    let sk = serde_json::from_slice(&plaintext)
      .context("Error deserializing decrypted secret key")?;
    Ok(SecretKey(sk))
  }

  pub fn from_string(
    s: &str,
    password: Option<&str>,
  ) -> Result<Result<Self, Jwe>> {
    let sk: Result<InnerSecretKey, _> = serde_json::from_str(s);
    if let Ok(sk) = sk {
      if password.is_some() {
        Err(anyhow!("Secret key unexpectedly has no password"))?;
      }
      return Ok(Ok(SecretKey(sk)));
    }
    let jwe: Jwe = serde_json::from_str(s)
      .context("Error deserializing secret key")?;
    match password {
      Some(password) => Self::from_jwe(jwe, password).map(Ok),
      None => Ok(Err(jwe)),
    }
  }

  pub fn from_file(
    path: impl AsRef<Path>,
    password: Option<&str>,
  ) -> Result<Result<Self, Jwe>> {
    let path = path.as_ref();
    let path_err = || format!("Error reading file {path:?}");
    let mut s = ZeroizingString::new();
    s.read_to_string(File::open(path).with_context(path_err)?)
      .with_context(path_err)?;
    Self::from_string(&s, password)
  }

  pub fn read_password_from_cli(
    password_file: Option<impl AsRef<Path>>,
    no_password: bool,
    env_var: impl AsRef<OsStr>,
    encrypting: bool,
  ) -> Result<Option<ZeroizingString>> {
    assert!(password_file.is_none() || !no_password);
    let env_var = env_var.as_ref();
    let password = if no_password {
      None
    } else if let Some(path) = password_file {
      let path = path.as_ref();
      let mut password = ZeroizingString::new();
      if path == Path::new("-") {
        password
          .read_line(std::io::stdin().lock())
          .context("Error reading password from stdin")?;
      } else {
        let file = std::fs::File::open(path).with_context(|| {
          format!("Error reading password from file {path:?}")
        })?;
        let mut reader = std::io::BufReader::new(file);
        password.read_line(&mut reader).with_context(|| {
          format!("Error reading password from file {path:?}")
        })?;
        let mut extra = [0u8; 1];
        if reader.read(&mut extra).unwrap_or(0) > 0 {
          eprintln!(
            "{}: Warning: Password file {path:?} has more than one line.",
            argv0()
          );
        }
      };
      if password.ends_with('\n') {
        password.pop();
      }
      if password.ends_with('\r') {
        password.pop();
      }
      Some(password)
    } else if let Ok(password) = std::env::var(env_var) {
      let password = ZeroizingString::from_string(password);
      Some(password)
    } else if encrypting {
      let password = loop {
        let p1 = rpassword::prompt_password(
          "Enter password to encrypt secret key: ",
        )?;
        let p1 = ZeroizingString::from_string(p1);
        if let Err(e) = check_password_conformance(&p1) {
          eprintln!("Warning: {e}.");
          continue;
        }
        let p2 = rpassword::prompt_password(
          "Enter password again to confirm: ",
        )?;
        let p2 = ZeroizingString::from_string(p2);
        if *p2 != *p1 {
          eprintln!("Passwords do not match.");
          continue;
        }
        if let Err(e) = check_password_strength(&p1, &[]) {
          eprintln!("Warning: {e}.");
          eprint!("Are you sure you want to use this password [y/N]? ");
          let mut s = String::new();
          std::io::stdin().lock().read_line(&mut s)?;
          let s = s.trim();
          if s != "y" && s != "Y" {
            continue;
          }
        }
        break p1;
      };
      Some(password)
    } else {
      None
    };
    if let Some(password) = &password
      && encrypting
    {
      check_password_conformance(password)?;
    }
    Ok(password)
  }

  pub fn from_cli(
    path: impl AsRef<Path>,
    password_file: Option<impl AsRef<Path>>,
    no_password: bool,
    env_var: impl AsRef<OsStr>,
  ) -> Result<Self> {
    assert!(password_file.is_none() || !no_password);
    let password = Self::read_password_from_cli(
      password_file,
      no_password,
      env_var,
      false,
    )?;
    let password = password.as_ref().map(|x| x.as_str());
    match Self::from_file(path, password)? {
      Ok(sk) => Ok(sk),
      Err(jwe) => {
        if no_password {
          Err(anyhow!("Secret key unexpectedly has a password"))
        } else {
          let password = rpassword::prompt_password(
            "Enter password to decrypt secret key: ",
          )?;
          let password = ZeroizingString::from_string(password);
          Self::from_jwe(jwe, password.as_str())
        }
      }
    }
  }
}

impl PublicKey {
  pub fn sig_pk(&self) -> &SigPublicKey {
    &self.sig_pk
  }

  pub fn new_encryptor(
    &self,
    rng: &mut Rng,
  ) -> Result<(Encryptor, EncapsulatedKey)> {
    let (encapsulated_key, encryptor) =
      hpke::setup_sender::<HpkeAead, HpkeKdf, HpkeKem, _>(
        &OpModeS::Base,
        &self.enc_pk,
        ENC_CONTEXT,
        rng,
      )
      .map_err(|e| {
        anyhow!("{e}").context("Failed to create encryptor")
      })?;
    let mut encapsulated_key_bytes = [0; ENCAPSULATED_KEY_SIZE];
    encapsulated_key.write_exact(&mut encapsulated_key_bytes);
    let encryptor = Encryptor(encryptor);
    Ok((encryptor, encapsulated_key_bytes))
  }

  pub fn to_string(&self) -> Result<String> {
    serde_json::to_string(self).context("Error serializing public key")
  }

  pub fn to_file(&self, path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    let content = self.to_string()?;
    write_file(path, content, None)?;
    Ok(())
  }

  pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
    read_json_file(path)
  }
}

impl SigPublicKey {
  pub fn verify(
    &self,
    message: &[u8],
    signature: &Signature,
  ) -> Result<()> {
    let mut m = Vec::new();
    m.push(SIG_CONTEXT_LEN_U8);
    m.extend_from_slice(SIG_CONTEXT);
    m.extend_from_slice(message);
    self
      .0
      .verify(&m, &signature.0)
      .context("Failed to verify signature")
  }
}

impl Serialize for InnerSecretKey {
  fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
  where
    S: Serializer,
  {
    let sig_d_bytes = Zeroizing::new(self.sig_sk.to_bytes());
    let sig_d_string = ZeroizingString::from_string(
      URL_SAFE_NO_PAD.encode(&sig_d_bytes),
    );
    let enc_d_bytes = Zeroizing::new(self.enc_sk.to_bytes());
    let enc_d_string = ZeroizingString::from_string(
      URL_SAFE_NO_PAD.encode(&enc_d_bytes),
    );
    let enc_pk_bytes = self.pk.enc_pk.to_bytes();
    let (enc_x, enc_y) =
      hpke_suite::enc_pk_to_xy(enc_pk_bytes.as_slice());
    Jwks {
      keys: vec![
        Jwk {
          kty: JWK_SIG_KTY.to_owned(),
          crv: JWK_SIG_CRV.to_owned(),
          use_: "sig".to_owned(),
          alg: JWK_SIG_ALG.to_owned(),
          x: URL_SAFE_NO_PAD.encode(self.pk.sig_pk.0.to_bytes()),
          y: None,
          d: Some(sig_d_string),
        },
        Jwk {
          kty: JWK_ENC_KTY.to_owned(),
          crv: JWK_ENC_CRV.to_owned(),
          use_: "enc".to_owned(),
          alg: JWK_ENC_ALG.to_owned(),
          x: enc_x,
          y: enc_y,
          d: Some(enc_d_string),
        },
      ],
    }
    .serialize(serializer)
  }
}

impl Serialize for PublicKey {
  fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
  where
    S: Serializer,
  {
    let enc_pk_bytes = self.enc_pk.to_bytes();
    let (enc_x, enc_y) =
      hpke_suite::enc_pk_to_xy(enc_pk_bytes.as_slice());
    Jwks {
      keys: vec![
        Jwk {
          kty: JWK_SIG_KTY.to_owned(),
          crv: JWK_SIG_CRV.to_owned(),
          use_: "sig".to_owned(),
          alg: JWK_SIG_ALG.to_owned(),
          x: URL_SAFE_NO_PAD.encode(self.sig_pk.0.to_bytes()),
          y: None,
          d: None,
        },
        Jwk {
          kty: JWK_ENC_KTY.to_owned(),
          crv: JWK_ENC_CRV.to_owned(),
          use_: "enc".to_owned(),
          alg: JWK_ENC_ALG.to_owned(),
          x: enc_x,
          y: enc_y,
          d: None,
        },
      ],
    }
    .serialize(serializer)
  }
}

impl Serialize for SigPublicKey {
  fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
  where
    S: Serializer,
  {
    let s = URL_SAFE_NO_PAD.encode(self.0.to_bytes());
    serializer.serialize_str(&s)
  }
}

impl Display for SigPublicKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&URL_SAFE_NO_PAD.encode(self.0.to_bytes()))
  }
}

impl Serialize for Signature {
  fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
  where
    S: Serializer,
  {
    let s = URL_SAFE_NO_PAD.encode(self.0.to_bytes());
    serializer.serialize_str(&s)
  }
}

struct ParsedKeys {
  sig_pk: SigPublicKey,
  sig_sk: Option<ed25519_dalek::SigningKey>,
  enc_pk: HpkePublicKey,
  enc_sk: Option<HpkePrivateKey>,
}

fn parse_keys<'de, D: Deserializer<'de>>(
  deserializer: D,
  is_secret: bool,
) -> Result<ParsedKeys, D::Error> {
  let jwks = Jwks::deserialize(deserializer)?;
  if jwks.keys.len() != 2 {
    return Err(de_err!(".keys: Expected exactly two keys"));
  }

  let mut sig_i = None;
  let mut enc_i = None;

  for (i, jwk) in jwks.keys.iter().enumerate() {
    match jwk.use_.as_str() {
      "sig" => {
        if sig_i.is_some() {
          return Err(de_err!(
            ".keys[{i}]: Expected exactly one sig key"
          ));
        }
        sig_i = Some(i);
      }
      "enc" => {
        if enc_i.is_some() {
          return Err(de_err!(
            ".keys[{i}]: Expected exactly one enc key"
          ));
        }
        enc_i = Some(i);
      }
      _ => {
        return Err(de_err!(".keys[{i}].use: Expected sig or enc"));
      }
    }
  }

  let sig_i = match sig_i {
    Some(i) => i,
    None => return Err(de_err!(".keys: Missing sig key")),
  };
  let enc_i = match enc_i {
    Some(i) => i,
    None => return Err(de_err!(".keys: Missing enc key")),
  };

  let sig_jwk = &jwks.keys[sig_i];
  let enc_jwk = &jwks.keys[enc_i];

  if sig_jwk.kty != JWK_SIG_KTY {
    return Err(de_err!(".keys[{sig_i}].kty: Expected {JWK_SIG_KTY}"));
  }
  if sig_jwk.crv != JWK_SIG_CRV {
    return Err(de_err!(".keys[{sig_i}].crv: Expected {JWK_SIG_CRV}"));
  }
  if sig_jwk.alg != JWK_SIG_ALG {
    return Err(de_err!(".keys[{sig_i}].alg: Expected {JWK_SIG_ALG}"));
  }

  if enc_jwk.kty != JWK_ENC_KTY {
    return Err(de_err!(".keys[{enc_i}].kty: Expected {JWK_ENC_KTY}"));
  }
  if enc_jwk.crv != JWK_ENC_CRV {
    return Err(de_err!(".keys[{enc_i}].crv: Expected {JWK_ENC_CRV}"));
  }
  if enc_jwk.alg != JWK_ENC_ALG {
    return Err(de_err!(".keys[{enc_i}].alg: Expected {JWK_ENC_ALG}"));
  }
  if sig_jwk.y.is_some() {
    return Err(de_err!(".keys[{sig_i}].y: Expected no y"));
  }

  let sig_x = match URL_SAFE_NO_PAD.decode(&sig_jwk.x) {
    Ok(x) => x,
    Err(_) => return Err(de_err!(".keys[{sig_i}].x: Invalid base64")),
  };
  let enc_x = match URL_SAFE_NO_PAD.decode(&enc_jwk.x) {
    Ok(x) => x,
    Err(_) => return Err(de_err!(".keys[{enc_i}].x: Invalid base64")),
  };
  let enc_y = match enc_jwk.y.as_ref() {
    Some(y) => match URL_SAFE_NO_PAD.decode(y) {
      Ok(b) => Some(b),
      Err(_) => {
        return Err(de_err!(".keys[{enc_i}].y: Invalid base64"));
      }
    },
    None => None,
  };

  let sig_pk_bytes: RawSigPublicKey = match sig_x.try_into() {
    Ok(x) => x,
    Err(_) => return Err(de_err!(".keys[{sig_i}].x: Invalid length")),
  };
  let pk_enc_bytes: RawEncPublicKey =
    match hpke_suite::xy_to_enc_pk_bytes(&enc_x, enc_y.as_deref()) {
      Ok(b) => b,
      Err(e) => return Err(de_err!(".keys[{enc_i}]: {e}")),
    };

  let sig_pk =
    match ed25519_dalek::VerifyingKey::from_bytes(&sig_pk_bytes) {
      Ok(k) => k,
      Err(_) => {
        return Err(de_err!(".keys[{sig_i}].x: Invalid public key"));
      }
    };
  let enc_pk = match HpkePublicKey::from_bytes(&pk_enc_bytes) {
    Ok(k) => k,
    Err(_) => {
      return Err(de_err!(".keys[{enc_i}].x: Invalid public key"));
    }
  };

  let sig_sk = if is_secret {
    let d = match sig_jwk.d.as_ref() {
      Some(d) => d,
      None => return Err(de_err!(".keys[{sig_i}]: Missing d")),
    };
    let mut sig_d =
      ZeroizingVec::filled(0u8, base64::decoded_len_estimate(d.len()));
    let n = match URL_SAFE_NO_PAD.decode_slice(d, &mut sig_d) {
      Ok(n) => n,
      Err(_) => {
        return Err(de_err!(".keys[{sig_i}].d: Invalid base64"));
      }
    };
    let sk_sig_bytes: &RawSigSecretKey =
      match <&RawSigSecretKey>::try_from(&sig_d[..n]) {
        Ok(x) => x,
        Err(_) => {
          return Err(de_err!(".keys[{sig_i}].d: Invalid length"));
        }
      };
    let sig_sk = ed25519_dalek::SigningKey::from_bytes(sk_sig_bytes);
    if sig_sk.verifying_key().to_bytes() != sig_pk.to_bytes() {
      return Err(de_err!(".keys[{sig_i}]: Mismatch between x and d"));
    }
    Some(sig_sk)
  } else {
    if sig_jwk.d.is_some() {
      return Err(de_err!(".keys[{sig_i}].d: Expected no d"));
    }
    None
  };

  let enc_sk = if is_secret {
    let d = match enc_jwk.d.as_ref() {
      Some(d) => d,
      None => return Err(de_err!(".keys[{enc_i}]: Missing d")),
    };
    let mut enc_d =
      ZeroizingVec::filled(0u8, base64::decoded_len_estimate(d.len()));
    let n = match URL_SAFE_NO_PAD.decode_slice(d, &mut enc_d) {
      Ok(n) => n,
      Err(_) => {
        return Err(de_err!(".keys[{enc_i}].d: Invalid base64"));
      }
    };
    let sk_enc_bytes: &RawEncSecretKey =
      match <&RawEncSecretKey>::try_from(&enc_d[..n]) {
        Ok(x) => x,
        Err(_) => {
          return Err(de_err!(".keys[{enc_i}].d: Invalid length"));
        }
      };
    let enc_sk = match HpkePrivateKey::from_bytes(sk_enc_bytes) {
      Ok(k) => k,
      Err(_) => {
        return Err(de_err!(".keys[{enc_i}].d: Invalid private key"));
      }
    };
    let derived_pk_enc = HpkeKem::sk_to_pk(&enc_sk);
    if derived_pk_enc.to_bytes() != enc_pk.to_bytes() {
      let xy = if enc_y.is_some() { "x, y," } else { "x" };
      return Err(de_err!(
        ".keys[{enc_i}]: Mismatch between {xy} and d"
      ));
    }
    Some(enc_sk)
  } else {
    if enc_jwk.d.is_some() {
      return Err(de_err!(".keys[{enc_i}].d: Expected no d"));
    }
    None
  };

  let sig_pk = SigPublicKey(sig_pk);

  Ok(ParsedKeys {
    sig_pk,
    sig_sk,
    enc_pk,
    enc_sk,
  })
}

impl<'de> Deserialize<'de> for InnerSecretKey {
  fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
  where
    D: Deserializer<'de>,
  {
    let keys = parse_keys(deserializer, true)?;
    let sig_sk = keys.sig_sk.unwrap();
    let enc_sk = keys.enc_sk.unwrap();
    let sig_pk = keys.sig_pk;
    let enc_pk = keys.enc_pk;
    let pk = PublicKey { sig_pk, enc_pk };
    Ok(Self { sig_sk, enc_sk, pk })
  }
}

impl<'de> Deserialize<'de> for PublicKey {
  fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
  where
    D: Deserializer<'de>,
  {
    let keys = parse_keys(deserializer, false)?;
    Ok(Self {
      sig_pk: keys.sig_pk,
      enc_pk: keys.enc_pk,
    })
  }
}

impl<'de> Deserialize<'de> for SigPublicKey {
  fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
  where
    D: Deserializer<'de>,
  {
    let s = String::deserialize(deserializer)?;
    let bytes = URL_SAFE_NO_PAD
      .decode(&s)
      .map_err(|_| D::Error::custom("Invalid base64"))?;
    let bytes: RawSigPublicKey = bytes
      .try_into()
      .map_err(|_| D::Error::custom("Invalid length"))?;
    let pk = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
      .map_err(|_| D::Error::custom("Invalid public key"))?;
    Ok(Self(pk))
  }
}

impl<'de> Deserialize<'de> for Signature {
  fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
  where
    D: Deserializer<'de>,
  {
    let s = String::deserialize(deserializer)?;
    let bytes = URL_SAFE_NO_PAD
      .decode(&s)
      .map_err(|_| D::Error::custom("Invalid base64"))?;
    let bytes: RawSignature = bytes
      .try_into()
      .map_err(|_| D::Error::custom("Invalid length"))?;
    let sig = ed25519_dalek::Signature::from_bytes(&bytes);
    Ok(Self(sig))
  }
}

#[cfg(test)]
mod tests;
