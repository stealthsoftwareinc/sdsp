#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "step_three_common.h"

using namespace emp;
using namespace std;

// Each fp32 result bit revealed as an XOR share to BOTH parties (label LSB);
// the two parties' shares XOR back to the cleartext bit. Purely local.
static uint32_t float_xor_share(SH2PCSession &sess, const F32 &v) {
	uint32_t s = 0;
	for (int i = 0; i < 32; ++i) {
		Bit bi(sess.ctx(), v.w[i]);
		if (sess.reveal(bi, XOR).value()) s |= (1u << i);
	}
	return s;
}

// Fixed-point scale of the int64 inputs: 2^20. The Σ-of-products quantities
// XᵀX, Xᵀy and yᵀy are the same bilinear form and all decode to real units with
// Int64ToFloat(·, kScale), so RSS = yᵀy − βᵀb is dimensionally consistent.
// Hoisted so the Cholesky solve and every Int64ToFloat below share one scale.
static constexpr int kScale = 20;

int main(int argc, char** argv) {
	// argv: <pid> <port> <normal_eq_share> <y_share> <count_share>
	//       [alice_host] [tls_cert tls_key tls_ca]
	// A regression intercept is ALWAYS fitted: step_three borders the normal
	// equations with the X column-sums + matched count (from the count-share
	// file), so no constant input column is needed and step_two is unchanged.
	if (argc < 6) {
		fprintf(stderr, "usage: %s <pid> <port> <normal_eq_share> <y_share> "
		        "<count_share> [alice_host] [tls_cert tls_key tls_ca]\n", argv[0]);
		return 2;
	}
	int party = atoi(argv[1]);
	int port  = atoi(argv[2]);
	if (party != ALICE && party != BOB) {
		fprintf(stderr, "step_three: pid must be 1 (ALICE) or 2 (BOB)\n");
		return 2;
	}

	// Normal-equation shares (flat int64: [dim, XᵀX row-major, Xᵀy]).
	vector<int64_t> in;
	if (!read_int64_file(string(argv[3]), in) || in.empty()) {
		fprintf(stderr, "step_three: cannot read share file %s\n", argv[3]);
		return 1;
	}
	const int dimen = static_cast<int>(in[0]);
	if (dimen <= 0 ||
	    in.size() != 1 + static_cast<size_t>(dimen) * dimen + dimen) {
		fprintf(stderr, "step_three: malformed share file %s (dim=%d, "
		        "%zu int64 values)\n", argv[3], dimen, in.size());
		return 1;
	}

	// y shares (step_one `<prefix>_y.bin`, matrix layout: rows = N, cols = 1).
	// yᵀy comes from here — a more controllable source than re-deriving it inside
	// step_two — so the normal-equation file layout is unchanged. N here is the
	// PADDED row count (n1+n2, public); the true observation count m (matched
	// rows only) arrives separately as a share in `<prefix>_count.bin` below.
	uint64_t yrows = 0, ycols = 0;
	vector<int64_t> ysh;
	if (!read_matrix_i64(string(argv[4]), yrows, ycols, ysh)) {
		fprintf(stderr, "step_three: cannot read y share file %s\n", argv[4]);
		return 1;
	}
	if (ycols != 1) {
		fprintf(stderr, "step_three: expected a single y column, got cols=%llu\n",
		        (unsigned long long)ycols);
		return 1;
	}
	const int n_padded = static_cast<int>(yrows);   // padded row count N (public)
	if (n_padded <= dimen) {
		fprintf(stderr, "step_three: need N (%d) > dim (%d)\n", n_padded, dimen);
		return 1;
	}

	// Auxiliary shares (step_one `<prefix>_count.bin`): [ m, colsum(X)... ], this
	// party's additive shares. m = matched-row count (true observation count);
	// the SE degrees of freedom are df = m − p, m stays secret (reconstructed
	// in-circuit, never revealed; n_padded = N is only a public sanity bound).
	// colsum(X) = Xᵀ1, the intercept border. The file must hold 1 + dim int64.
	vector<int64_t> csh;
	if (!read_int64_file(string(argv[5]), csh) || static_cast<int>(csh.size()) != dimen + 1) {
		fprintf(stderr, "step_three: count/aux file %s must hold 1+dim (%d) int64 "
		        "(m + column sums)\n", argv[5], dimen + 1);
		return 1;
	}
	const int64_t m_share = csh[0];

	// Optional argv[6]: Alice's host (used by Bob to connect across machines).
	const char* alice_host = (argc > 6) ? argv[6] : "127.0.0.1";

	// Optional argv[7..9]: explicit TLS PEM paths (cert, key, ca). When all three
	// are given the channel is mTLS; otherwise it is a plain NetIO.
	const char* explicit_cert = (argc > 7) ? argv[7] : "";
	const char* explicit_key  = (argc > 8) ? argv[8] : "";
	const char* explicit_ca   = (argc > 9) ? argv[9] : "";

	std::unique_ptr<IOChannel> io =
		make_io(party, alice_host, port, explicit_cert, explicit_key, explicit_ca);
	SH2PCSession sess(io.get(), party);
	Ctx &ctx = sess.ctx();

	// Reconstruct the secret-shared normal equations: each party inputs its own
	// additive share; input<Int64>(owner, v) takes only the owner's v, so the
	// two passes sum the BOB and ALICE shares mod 2^64.
	vector<vector<Int64>> A(dimen, vector<Int64>(dimen, Int64::constant(ctx, 0)));
	vector<Int64> b(dimen, Int64::constant(ctx, 0));

	int ptr = 1;
	for (int i = 0; i < dimen; ++i)
		for (int j = 0; j < dimen; ++j)
			A[i][j] = sess.input<Int64>(BOB, (int64_t)in[ptr++]);
	for (int i = 0; i < dimen; ++i)
		b[i] = sess.input<Int64>(BOB, (int64_t)in[ptr++]);
	ptr = 1;
	for (int i = 0; i < dimen; ++i)
		for (int j = 0; j < dimen; ++j)
			A[i][j] = A[i][j] + sess.input<Int64>(ALICE, (int64_t)in[ptr++]);
	for (int i = 0; i < dimen; ++i)
		b[i] = b[i] + sess.input<Int64>(ALICE, (int64_t)in[ptr++]);

	// Reconstruct y the same additive-share way (each party feeds its own ysh
	// once as BOB and once as ALICE; emp uses the owner's value). Blank/unmatched
	// rows are additive-shares of 0, so they add nothing to yᵀy.
	F32 yty = F32::constant(ctx, 0.0f);
	Int64 sy = Int64::constant(ctx, 0);            // Σy (= 1ᵀy), the intercept's Xᵀy entry
	vector<Int64> v;

	for (int i = 0; i < n_padded; ++i) {
		Int64 t = sess.input<Int64>(BOB, (int64_t)ysh[i]);
		v.push_back(t);
	}

	for (int i = 0; i < n_padded; ++i) {
		Int64 yi = v[i] + sess.input<Int64>(ALICE, (int64_t)ysh[i]);
		sy = sy + yi;
		F32 yf = Int64ToFloat(ctx, yi, kScale);    // SAME scale as Xᵀy / XᵀX
		yty = yty + yf * yf;
	}

	// Reconstruct the matched-row count m from the two additive shares (kept
	// secret). Used for the (intercept,intercept) = 1ᵀ1 = m border entry and the
	// SE degrees of freedom (df = m − p).
	Int64 m_obs = sess.input<Int64>(BOB, m_share)
	            + sess.input<Int64>(ALICE, m_share);

	// Always fit an intercept: border the normal equations with c = Xᵀ1 (column
	// sums, same 2^20 scale as A) and m (scaled to 2^20), and b with Σy. Solving
	// [[A, c],[cᵀ, m]] on [b; Σy] fits the intercept as the last coefficient.
	// step_two is unchanged — it still emits the dim×dim system; the extra
	// row/col is assembled here.
	vector<vector<Int64>> A2(dimen + 1, vector<Int64>(dimen + 1, Int64::constant(ctx, 0)));
	vector<Int64> b2(dimen + 1, Int64::constant(ctx, 0));
	for (int i = 0; i < dimen; ++i) {
		for (int j = 0; j < dimen; ++j) A2[i][j] = A[i][j];
		Int64 cj = sess.input<Int64>(BOB,   (int64_t)csh[1 + i])
		         + sess.input<Int64>(ALICE, (int64_t)csh[1 + i]);
		A2[i][dimen] = cj;
		A2[dimen][i] = cj;
		b2[i] = b[i];
	}
	A2[dimen][dimen] = m_obs * Int64::constant(ctx, (int64_t)1 << kScale);
	b2[dimen] = sy;

	CholResult res = solve_beta_cholesky(ctx, A2, b2, kScale);
	vector<F32> se = standard_errors_cholesky(ctx, res.L, res.beta, res.b,
	                                          yty, m_obs, dimen + 1);

	// Reveal full_rank, β and SE to BOTH parties as XOR shares, in binary.
	// The 2n coefficient statistics are emitted as n interleaved (β_j, SE_j)
	// pairs — row-major over the n×2 result table, one (coefficient, standard
	// error) pair per coefficient. Each value is an XOR share (the two parties'
	// bytes/words XOR to the cleartext):
	//   [ full_rank : 1 byte ][ (β_0,SE_0), (β_1,SE_1), … , (β_{n-1},SE_{n-1}) ]
	const int n = static_cast<int>(res.beta.size());
	uint8_t fr_share = sess.reveal(res.full_rank, XOR).value() ? 1 : 0;
	// Both parties fill the pairs in the same deterministic order so the XOR
	// share words line up positionally when the two files are recombined.
	vector<uint32_t> pairs(2 * n);
	for (int i = 0; i < n; ++i) {
		pairs[2 * i]     = float_xor_share(sess, res.beta[i]);
		pairs[2 * i + 1] = float_xor_share(sess, se[i]);
	}

	const string out = (party == ALICE) ? "beta_share_alice.bin"
	                                     : "beta_share_bob.bin";
	ofstream ofs(out, ios::binary);
	ofs.write(reinterpret_cast<char*>(&fr_share), 1);
	ofs.write(reinterpret_cast<char*>(pairs.data()), 2 * n * sizeof(uint32_t));
	ofs.close();

	cout << "Number of AND gates:\t" << sess.num_and() << "\n";
	sess.finalize();
	return 0;
}
