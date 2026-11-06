#ifndef SDSP_STEP_THREE_COMMON_H
#define SDSP_STEP_THREE_COMMON_H

// Shared helpers for step_three (solve β + per-coefficient standard errors).
// Header-only / inline: channel bring-up, int64→Float conversion, the Cholesky
// solver (with the full-rank flag), and the flat int64 share reader.
//
// Ported to the BooleanContext / SH2PCSession API: all circuit values are
// typed over SH2PCSession::ctx_t (Int_T / UInt_T / Float_T / Bit_T), and the
// circuit helpers take the session's ctx instead of relying on a global
// protocol-execution singleton.

#include <array>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cmath>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include "emp-sh2pc/emp-sh2pc.h"

using namespace emp;
using namespace std;

// Circuit value types over the session's gate context.
using Ctx   = SH2PCSession::ctx_t;
using CWire = Ctx::Wire;
using Bit   = Bit_T<Ctx>;
using Int64 = Int_T<Ctx, 64>;
using U64   = UInt_T<Ctx, 64>;
using F32   = Float_T<Ctx, 32>;

// ---------------------------------------------------------------------------
// Channel bring-up. When explicit cert/key/ca PEM paths are all supplied, the
// protocol runs over an mTLS TLSIO (both sides verify). Otherwise it falls back
// to a plain, unencrypted NetIO on the same host/port — no PKI, no /tmp
// handoff. ALICE is the server (listens, address == nullptr); BOB connects to
// alice_host.
// ---------------------------------------------------------------------------

// Build the mTLS TLSConfig from the three caller-supplied PEM paths.
inline TLSConfig make_tls_cfg(int party,
                              const char *cert,
                              const char *key,
                              const char *ca) {
	TLSConfig cfg;
	cfg.is_tls_server = (party == ALICE);
	cfg.cert_pem_path = cert;
	cfg.key_pem_path  = key;
	cfg.ca_pem_path   = ca;
	cfg.require_peer_cert    = true;   // mTLS — both sides verify
	cfg.insecure_skip_verify = false;
	return cfg;
}

// Returns a TLSIO when all three PEM paths are non-empty, else a plain NetIO.
// The concrete channel is owned by the returned unique_ptr; callers pass
// io.get() (an IOChannel*) to the session.
inline std::unique_ptr<IOChannel> make_io(
		int party, const char *alice_host, int port,
		const char *cert, const char *key, const char *ca) {
	const char *addr = (party == ALICE) ? nullptr : alice_host;
	const bool use_tls = cert && cert[0] && key && key[0] && ca && ca[0];
	if (!use_tls) {
		return std::make_unique<NetIO>(addr, port);
	}
	return std::make_unique<TLSIO>(addr, port, make_tls_cfg(party, cert, key, ca));
}

// Zero-extend `m` low wires to a full 64-bit unsigned value.
inline U64 zero_extend_u64(Ctx &ctx, const CWire *lo, int m) {
	std::array<CWire, 64> a{};
	for (int i = 0; i < 64; ++i) a[i] = (i < m) ? lo[i] : ctx.public_bit(false);
	return U64::from_wires(ctx, a.data());
}

// int64 fixed-point (scale 2^s) -> IEEE-754 single-precision Float, in-circuit.
// Builds the IEEE bit pattern (sign | exponent | mantissa) directly into a
// Float_T via from_wires; zero is forced to +0.0 by an oblivious select.
inline F32 Int64ToFloat(Ctx &ctx, const Int64 &input, int s) {
	Bit  signBit = input[63];                       // MSB = sign
	Int64 magS   = input.select(signBit, -input);   // signBit ? -input : input  == |input|
	U64   mag    = magS.as_unsigned();

	Bit isZero = (mag == U64::constant(ctx, 0));

	// Highest set-bit index in [0,63] for nonzero input = 63 - leading_zeros.
	auto lz   = mag.leading_zeros();                          // UInt_T<Ctx, 7>
	U64  lz64 = zero_extend_u64(ctx, lz.data(), (int)decltype(lz)::width());
	U64  idx  = U64::constant(ctx, 63) - lz64;

	// Align the leading 1 to mantissa bit 23: right-shift if idx>=23 else left.
	Bit ge23   = (idx >= U64::constant(ctx, 23));
	U64 shiftR = mag >> (idx - U64::constant(ctx, 23));
	U64 shiftL = mag << (U64::constant(ctx, 23) - idx);
	U64 shifted = shiftL.select(ge23, shiftR);                // ge23 ? shiftR : shiftL

	// Exponent = highest_bit_index + bias(127) - scale.
	U64 expv = idx + U64::constant(ctx, 127 - s);

	// Assemble fp32: bits [0,22] mantissa, [23,30] exponent, [31] sign.
	std::array<CWire, 32> wbits{};
	for (int i = 0; i < 23; ++i) wbits[i]      = shifted.data()[i];
	for (int i = 0; i < 8;  ++i) wbits[23 + i] = expv.data()[i];
	wbits[31] = signBit.w;
	F32 out = F32::from_wires(ctx, wbits.data());

	return out.select(isZero, F32::constant(ctx, 0.0f));      // isZero ? +0.0 : out
}

// β plus a full-rank flag. full_rank is true iff every Cholesky pivot stayed
// above eps, i.e. XᵀX is (numerically) positive definite. When false the
// system is rank-deficient and β is not trustworthy (it degrades to NaN/inf,
// since sqrt/division run obliviously on the bad pivot).
//
// L and b are exposed so the standard-error computation can reuse the factor
// and the real-valued Xᵀy instead of recomputing them: A = L Lᵀ gives diag(A⁻¹)
// without a full inverse, and b is the same real-valued Xᵀy used to collapse
// RSS = yᵀy − βᵀb.
struct CholResult {
	vector<F32>         beta;
	Bit                 full_rank;
	vector<vector<F32>> L;   // Cholesky factor (lower-triangular)
	vector<F32>         b;   // real-valued Xᵀy after Int64ToFloat
};

inline CholResult solve_beta_cholesky(
		Ctx &ctx,
		const vector<vector<Int64>> &iA,
		const vector<Int64> &ib,
		int scale,
		float eps = 1e-3f) {
	const int n = static_cast<int>(iA.size());
	assert(n > 0);
	assert(static_cast<int>(ib.size()) == n);
	for (int i = 0; i < n; ++i)
		assert(static_cast<int>(iA[i].size()) == n);

	vector<vector<F32>> A(n, vector<F32>(n, F32::constant(ctx, 0.0f)));
	vector<F32> b(n, F32::constant(ctx, 0.0f));

	for (int i = 0; i < n; ++i) {
		for (int j = 0; j < n; ++j)
			A[i][j] = Int64ToFloat(ctx, iA[i][j], scale);
		b[i] = Int64ToFloat(ctx, ib[i], scale);
	}

	const F32 zero = F32::constant(ctx, 0.0f);
	vector<vector<F32>> L(n, vector<F32>(n, zero));

	// Rank-deficiency detector: OR over the diagonal pivots of (pivot <= eps).
	const F32 eps_f = F32::constant(ctx, eps);
	Bit deficient = Bit::constant(ctx, false);

	// Cholesky factorization: A = L * L^T
	//   L[i][j] = (A[i][j] - sum_{k<j} L[i][k]L[j][k]) / L[j][j],  i > j
	//   L[i][i] = sqrt(A[i][i] - sum_{k<i} L[i][k]^2)
	for (int i = 0; i < n; ++i) {
		for (int j = 0; j <= i; ++j) {
			F32 sum = zero;
			for (int k = 0; k < j; ++k)
				sum = sum + L[i][k] * L[j][k];

			if (i == j) {
				F32 diag = A[i][i] - sum;
				deficient = deficient | diag.less_equal(eps_f);
				L[i][j] = diag.sqrt();
			} else {
				L[i][j] = (A[i][j] - sum) / L[j][j];
			}
		}
	}

	// Forward solve: L z = b
	vector<F32> z(n, zero);
	for (int i = 0; i < n; ++i) {
		F32 sum = zero;
		for (int k = 0; k < i; ++k)
			sum = sum + L[i][k] * z[k];
		z[i] = (b[i] - sum) / L[i][i];
	}

	// Backward solve: L^T beta = z
	vector<F32> beta(n, zero);
	for (int i = n - 1; i >= 0; --i) {
		F32 sum = zero;
		for (int k = i + 1; k < n; ++k)
			sum = sum + L[k][i] * beta[k];
		beta[i] = (z[i] - sum) / L[i][i];
	}

	return { beta, !deficient, L, b };
}

// diag(A⁻¹) for A = L Lᵀ.  M = L⁻¹ (lower-triangular) by forward substitution,
// then (A⁻¹)_jj = Σ_i M_ij² = ‖column j of M‖² — no need to form the full
// inverse. All oblivious in fp32.
inline vector<F32> diag_inverse_from_chol(Ctx &ctx, const vector<vector<F32>> &L) {
	const int n    = static_cast<int>(L.size());
	const F32 zero = F32::constant(ctx, 0.0f);
	const F32 one  = F32::constant(ctx, 1.0f);

	vector<vector<F32>> M(n, vector<F32>(n, zero));   // lower-tri, entries i>=j
	for (int j = 0; j < n; ++j) {
		M[j][j] = one / L[j][j];
		for (int i = j + 1; i < n; ++i) {
			F32 sum = zero;
			for (int k = j; k < i; ++k)
				sum = sum + L[i][k] * M[k][j];
			M[i][j] = (zero - sum) / L[i][i];          // = -sum / L[i][i]
		}
	}

	vector<F32> d(n, zero);
	for (int j = 0; j < n; ++j) {
		F32 s = zero;
		for (int i = j; i < n; ++i)                    // column j: rows j..n-1
			s = s + M[i][j] * M[i][j];
		d[j] = s;
	}
	return d;
}

// SE_j = sqrt( σ̂² · (A⁻¹)_jj ),  σ̂² = RSS/(m−p),  RSS = yᵀy − βᵀb.
//   Aβ = b collapses βᵀXᵀXβ to βᵀb, so RSS needs only normal-equation
//   quantities (plus yᵀy, sourced from the reconstructed responses).
//   yty and b must be at the SAME real scale (both via Int64ToFloat).
//   m is the matched-row count (df = m − p). It is secret-shared — never
//   revealed — so it is reconstructed in-circuit and the /(m−p) is an oblivious
//   divide (not the old multiply-by-public-reciprocal, which used the padded
//   row count N and so understated the standard errors).
//   RSS is clamped at 0 first: on a tight fit yᵀy − βᵀb is catastrophic
//   cancellation in fp32 and can go slightly negative, which would NaN sqrt.
inline vector<F32> standard_errors_cholesky(
		Ctx &ctx,
		const vector<vector<F32>> &L,
		const vector<F32> &beta,
		const vector<F32> &b,      // real-valued Xᵀy (CholResult::b)
		const F32 &yty,            // real-valued yᵀy (SAME scale as b)
		const Int64 &m_obs, int p) {
	const F32 zero = F32::constant(ctx, 0.0f);

	F32 rss = yty;
	for (int j = 0; j < p; ++j)
		rss = rss - beta[j] * b[j];
	rss = rss.select(rss.less_equal(zero), zero);      // (rss<=0)?0:rss

	// df = m − p, formed in-circuit from the secret count; guard df ≥ 1 so a
	// degenerate m ≤ p can't divide by zero (the full-rank flag already flags
	// such fits). df is a raw integer, so Int64ToFloat uses scale 0.
	Int64 df_i = m_obs - Int64::constant(ctx, p);
	F32   df   = Int64ToFloat(ctx, df_i, 0);
	df = df.select(df.less_equal(zero), F32::constant(ctx, 1.0f));   // (df<=0)?1:df
	F32 sigma2 = rss / df;                              // oblivious divide (secret df)

	vector<F32> dinv = diag_inverse_from_chol(ctx, L);
	vector<F32> se(p, zero);
	for (int j = 0; j < p; ++j)
		se[j] = (sigma2 * dinv[j]).sqrt();
	return se;
}

// Read a flat little-endian int64 file (step_two normal-equation layout:
// [dim, XᵀX row-major (dim²), Xᵀy (dim)]).
inline bool read_int64_file(const std::string& path, std::vector<int64_t>& out) {
	std::ifstream in(path, std::ios::binary);
	if (!in) return false;

	in.seekg(0, std::ios::end);
	std::streamsize size = in.tellg();
	in.seekg(0, std::ios::beg);

	if (size < 0 || size % sizeof(int64_t) != 0) return false;

	out.resize(size / sizeof(int64_t));
	return static_cast<bool>(in.read(reinterpret_cast<char*>(out.data()), size));
}

// Read a step_one matrix-binary share file:
//   [u64 LE num_rows][u64 LE num_cols][row-major int64 LE data].
// Used to pull in the per-party `<prefix>_y.bin` responses (rows = N, cols = 1).
inline bool read_matrix_i64(const std::string& path, uint64_t& rows, uint64_t& cols,
                            std::vector<int64_t>& data) {
	std::ifstream in(path, std::ios::binary);
	if (!in) return false;
	if (!in.read(reinterpret_cast<char*>(&rows), sizeof(uint64_t))) return false;
	if (!in.read(reinterpret_cast<char*>(&cols), sizeof(uint64_t))) return false;
	data.resize(rows * cols);
	if (rows * cols == 0) return true;
	return static_cast<bool>(
		in.read(reinterpret_cast<char*>(data.data()),
		        sizeof(int64_t) * rows * cols));
}

#endif // SDSP_STEP_THREE_COMMON_H
