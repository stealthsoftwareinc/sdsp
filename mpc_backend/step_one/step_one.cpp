// step_one: hybrid GC-keys / OT-payload one-to-many join.
//
// The join keeps the payload off the garbling path: ids become garbled
// composite keys; the XOR-shared payload stays XOR secret-shared and is moved
// only by string-OT (see hybrid_join.h), sharing the one GC channel. Output is
// additive-share files consumed by step_two / step_three and checked by
// check_xor_shares.
//
// Ported to the SH2PCSession API: the garbled keys live over sess.ctx(); the
// raw OT (IKNP) and its NetIO channel are constructed directly (the emp-ot
// chosen-message interface is unchanged).
//
// CLI:
//   step_one <party:1|2> <port>
//                    <input1_share> <input2_share>
//                    <output_prefix> <y_column_index>
//                    <input1_rows> <input2_rows> <input1_cols> <input2_cols>
//                    [alice_host] [cert] [key] [ca]

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

#include "emp-sh2pc/emp-sh2pc.h"
#include "emp-ot/emp-ot.h"

#include "share_io.h"      // TLS bring-up, raw reader, share writers
#include "hybrid_join.h"   // hybrid join + streamed B2A

using namespace emp;
using namespace std;

using Ctx   = SH2PCSession::ctx_t;
using CWire = Ctx::Wire;
using U64   = UInt_T<Ctx, 64>;

int main(int argc, char** argv) {
	if (argc < 11) {
		cerr << "usage: step_one <party:1|2> <port> "
		        "<input1_share> <input2_share> <output_prefix> <y_column_index> "
		        "<input1_rows> <input2_rows> <input1_cols> <input2_cols> [alice_host] [cert] [key] [ca]\n";
		return 1;
	}
	int party = atoi(argv[1]);
	int port  = atoi(argv[2]);
	if (party != ALICE && party != BOB) {
		cerr << "step_one: party must be 1 (ALICE) or 2 (BOB)\n"; return 1;
	}
	const char* in1_path   = argv[3];
	const char* in2_path   = argv[4];
	const string out_prefix = argv[5];
	const int y_col_index  = atoi(argv[6]);
	const int n1 = atoi(argv[7]);
	const int n2 = atoi(argv[8]);
	const int input1_cols = atoi(argv[9]);
	const int input2_cols = atoi(argv[10]);
	const char* alice_host    = (argc > 11) ? argv[11] : "127.0.0.1";
	const char* explicit_cert = (argc > 12) ? argv[12] : "";
	const char* explicit_key  = (argc > 13) ? argv[13] : "";
	const char* explicit_ca   = (argc > 14) ? argv[14] : "";

	if (n1 <= 0 || n2 <= 0 || input1_cols < 2 || input2_cols < 2) {
		cerr << "step_one: rows must be positive, input{1,2}_cols >= 2\n"; return 1;
	}
	const int pay1 = input1_cols - 1;    // table-1 payload width (64-bit cells)
	const int pay2 = input2_cols - 1;    // table-2 payload width
	const int Brec = pay1 + pay2;        // joined record = table-1 pay | table-2 pay
	const int N    = n1 + n2;
	const int ID   = 64;
	const int KEYW = ID + 1;             // (id << 1) | src

	// --- channel: mTLS TLSIO if PEM paths given, else plain NetIO ---
	std::unique_ptr<IOChannel> io =
		make_io(party, alice_host, port, explicit_cert, explicit_key, explicit_ca);
	IOChannel* gc_io = io.get();
	SH2PCSession sess(gc_io, party);
	Ctx& ctx = sess.ctx();
	// The OT for the payload moves runs over the SAME channel as the garbled
	// circuit — no second port, and the OT inherits whatever encryption the
	// channel provides. The two IKNP instances supply the bidirectional 1-of-2
	// OT the bit×string multiply needs (the session's own input-label OT is
	// single-direction + private).
	IKNP ots(ALICE, gc_io, false), otr(BOB, gc_io, false);

	// --- read this party's raw XOR-share bins (col 0 = id share, cols 1.. = payload) ---
	vector<int64_t> d1, d2;
	read_matrix_i64_binary_raw(in1_path, n1, input1_cols, d1);
	read_matrix_i64_binary_raw(in2_path, n2, input2_cols, d2);

	// --- XOR-SS payload records (no GC) + the (id, src) for each record ---
	// One extra "count" column (the last block of every record) holds a constant
	// 1 on the table-2 (FK) rows. It is an ordinary payload as far as the join is
	// concerned, so it rides the same blank-mask: after the join it is 1 on
	// exactly the matched rows and 0 on the blanks. Summing it after B2A yields an
	// additive share of the matched-row count m, which step_three needs for the
	// SE degrees of freedom (df = m − p) — without ever revealing m. The column is
	// peeled off before X.bin, so X / step_two / Charlie's triples are unchanged.
	const int cnt_col = Brec;          // index of the count column (last)
	const int Bcnt    = Brec + 1;      // record width including the count column
	vector<block> rec((size_t)N * Bcnt, zero_block);
	vector<int64_t> idsh(N); vector<int> srcv(N);
	// table-1 rows fill the pay1 slot [0, pay1); table-2 rows fill [pay1, pay1+pay2).
	auto load = [&](int base, const vector<int64_t>& d, int rows, int in_cols, int pay, int off, int srcbit) {
		for (int r = 0; r < rows; ++r) {
			int idx = base + r;
			idsh[idx] = d[(size_t)r * in_cols + 0]; srcv[idx] = srcbit;
			for (int c = 0; c < pay; ++c)
				rec[(size_t)idx * Bcnt + off + c] =
					makeBlock(0, (uint64_t)d[(size_t)r * in_cols + 1 + c]);
		}
	};
	load(0,  d1, n1, input1_cols, pay1, 0,    0);
	load(n1, d2, n2, input2_cols, pay2, pay1, 1);
	// count column = 1 on every table-2 (FK) row; XOR-shared as ALICE:1 / BOB:0.
	if (party == ALICE)
		for (int i = n1; i < N; ++i)
			rec[(size_t)i * Bcnt + cnt_col] = makeBlock(0, 1);

	// Reconstruct ids in the garbled circuit and form the composite key
	// (id << 1) | src as KEYW = ID+1 wires: bit 0 = src (public), bits 1.. = id.
	vector<sdsp::KeyT> K(N);
	for (int i = 0; i < N; ++i) {
		U64 ka = sess.input<U64>(ALICE, (uint64_t)idsh[i]);   // only ALICE's value used
		U64 kb = sess.input<U64>(BOB,   (uint64_t)idsh[i]);   // only BOB's value used
		U64 id = ka ^ kb;                                     // reconstructed id
		std::vector<CWire> kw((size_t)KEYW);
		kw[0] = ctx.public_bit((bool)srcv[i]);
		for (int b = 0; b < ID; ++b) kw[(size_t)b + 1] = id.w[b];
		K[i] = sdsp::KeyT::from_wires(ctx, kw.data(), KEYW);
	}

	// --- hybrid join + streamed B2A (OT shares the gc_io channel) ---
	// The count column travels as an extra table-2 payload block (pay2 + 1).
	sdsp::hybrid_join(sess, party, gc_io, &ots, &otr, gc_io, K, rec, N, pay1, pay2 + 1);
	vector<vector<int64_t>> shares_full;
	// B2A streams the N*Bcnt XOR-shared cells to additive shares, one OT
	// round-trip per `cvals` values. The library default (256) spends
	// ~N*Bcnt/256 rounds, which dominates latency on a high-RTT link. Batch as
	// wide as a fixed transient-OT memory budget allows: the sender holds
	// 64*(2 blocks + 1 uint64) = 2560 B per in-flight value, so a 256 MiB cap
	// converts the whole payload in a handful of rounds yet stays bounded for
	// large N. The output shares and what leaks are unchanged — this only trades
	// bounded RAM for far fewer rounds.
	const long b2a_bytes_per_val = 64 * (2 * (long)sizeof(block) + (long)sizeof(uint64_t));
	long b2a_cvals = (256L << 20) / b2a_bytes_per_val;             // memory-bounded chunk
	if (b2a_cvals > (long)N * Bcnt) b2a_cvals = (long)N * Bcnt;    // no larger than the payload
	if (b2a_cvals < 256)            b2a_cvals = 256;               // never worse than the default
	sdsp::hybrid_to_additive_shares(party, &ots, &otr, gc_io, rec, N, Bcnt, shares_full, (int)b2a_cvals);

	// Peel the count column back off. X / y come from the original Brec columns
	// only, so X.bin, y.bin, step_two and Charlie's triples are unchanged. The
	// count column sums (mod 2^64) to this party's additive share of m.
	vector<vector<int64_t>> shares(N, vector<int64_t>(Brec));
	int64_t m_share = 0;
	for (int i = 0; i < N; ++i) {
		for (int j = 0; j < Brec; ++j) shares[i][j] = shares_full[i][j];
		m_share += shares_full[i][cnt_col];
	}

	// OPEN the join size m (matched-row count) to both parties. m is held as a pair
	// of additive shares whose sum (mod 2^64) is the count, so revealing it is one
	// exchange-and-add. This discloses exactly m (the join / set-intersection
	// cardinality) and nothing about which rows matched; the table sizes n1, n2
	// already leak, and now the overlap size does too.
	int64_t join_size = 0;
	{
		int64_t peer_m = 0;
		gc_io->send_data(&m_share, sizeof(m_share));   // both send, then both recv:
		gc_io->flush();                                // 8 bytes each way, no deadlock
		gc_io->recv_data(&peer_m, sizeof(peer_m));
		join_size =
			static_cast<int64_t>(static_cast<uint64_t>(m_share) + static_cast<uint64_t>(peer_m));
		cout << "Join size (matched rows): " << join_size << "\n";
	}

	write_shares_to_file(out_prefix + "_shares.csv", shares);
	split_shares_and_write_binary(shares, y_col_index,
		out_prefix + "_X.bin", out_prefix + "_y.bin");

	// Auxiliary shares for step_three, written as [ m, colsum(X)... ]:
	//   m         = additive share of the matched-row count (SE degrees of freedom).
	//   colsum(X) = additive share of each X column's sum (Xᵀ1), in X.bin column
	//               order — the border row/col that lets step_three fit an
	//               intercept without a constant input column. These are plain
	//               local sums of additive shares, so step_two and the triples
	//               are unaffected.
	{
		std::vector<int64_t> aux;
		aux.push_back(m_share);
		for (int j = 0; j < Brec; ++j) {
			if (j == y_col_index) continue;
			int64_t s = 0;
			for (int i = 0; i < N; ++i) s += shares[i][j];
			aux.push_back(s);
		}
		std::ofstream mf(out_prefix + "_count.bin", std::ios::binary);
		mf.write(reinterpret_cast<const char*>(aux.data()),
		         aux.size() * sizeof(int64_t));
	}

	cout << "Number of AND gates:\t" << sess.num_and() << "\n";
	sess.finalize();
	return 0;
}
