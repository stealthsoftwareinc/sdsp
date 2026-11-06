#ifndef SDSP_HYBRID_JOIN_H
#define SDSP_HYBRID_JOIN_H
// One-to-many (PK->FK) join in the GC-keys / OT-payload split.
//
//   Keys are garbled (emp-sh2pc): every comparison + control bit is done in the
//   garbled circuit and exported as an XOR-share via sess.reveal(bit, XOR) (a
//   free Y2B). The payload never touches the garbling path: it is XOR secret-
//   shared (1 bit/wire instead of a 128-bit label) and moved only by string-OT
//   conditional swaps/selects over the same channel as the garbled circuit.
//   This keeps the heavy,
//   payload-width-dominated data movement off the garbler -- the garbled cost
//   is keys-only -- and shrinks the live payload state ~100x.
//
//   Pipeline: bitonic sort (cond_swap, per-layer batched) -> fill-down as a
//   log-depth segmented scan of carry[i]=a[i]*carry[i-1]^b[i] (one batched
//   mul_ss per pass) -> blank-mask (one batched mul_ss) -> streamed B2A.
//
//   Ported to the SH2PCSession API: the garbled keys are UInt_T over the
//   session's ctx and control bits are exported with sess.reveal(.,XOR); the
//   OT-payload machinery (str_ot / mul_ss / cond_swap / B2A) is unchanged --
//   the emp-ot OT::send(m0,m1,n) / recv(out,b,n) chosen-message interface is
//   the same across the API migration.
//
// PRECONDITION: table-1 (the first n1 records, src=0) ids are unique.
#include "emp-sh2pc/emp-sh2pc.h"
#include "emp-ot/emp-ot.h"
#include <vector>
#include <cstring>
#include <utility>

namespace sdsp {

using Ctx  = emp::SH2PCSession::ctx_t;
using KeyT = emp::UInt_T<Ctx, 0>;   // garbled composite key (id<<1)|src, dynamic width
using SBit = emp::Bit_T<Ctx>;

// ---- custom string-OT (one block-OT of a seed + PRG-expand to width) ----
// Correlated send: message 0 = m0, message 1 = m0 ^ d (computed inline -- no m1
// buffer). Receive XOR-accumulates the chosen message into `out` (no u buffer).
inline void str_ot_send(emp::OT* ot, emp::IOChannel* io,
                        const emp::block* m0, const emp::block* d, int M, int B) {
	std::vector<emp::block> s0(M), s1(M);
	emp::PRG p; p.random_block(s0.data(), M); p.random_block(s1.data(), M);
	ot->send(s0.data(), s1.data(), M);
	std::vector<emp::block> c((size_t)2*M*B), pad(B);
	for (int i = 0; i < M; ++i) {
		emp::PRG g0(&s0[i]); g0.random_block(pad.data(), B);
		for (int j = 0; j < B; ++j) c[(size_t)i*B+j] = m0[(size_t)i*B+j] ^ pad[j];
		emp::PRG g1(&s1[i]); g1.random_block(pad.data(), B);
		for (int j = 0; j < B; ++j)
			c[(size_t)M*B+(size_t)i*B+j] = m0[(size_t)i*B+j] ^ d[(size_t)i*B+j] ^ pad[j];
	}
	io->send_block(c.data(), (size_t)2*M*B); io->flush();
}
inline void str_ot_recv(emp::OT* ot, emp::IOChannel* io,
                        const bool* b, int M, int B, emp::block* out) {
	std::vector<emp::block> sb(M); ot->recv(sb.data(), b, M);
	std::vector<emp::block> c((size_t)2*M*B), pad(B); io->recv_block(c.data(), (size_t)2*M*B);
	for (int i = 0; i < M; ++i) {
		emp::PRG g(&sb[i]); g.random_block(pad.data(), B);
		const emp::block* cc = b[i] ? &c[(size_t)M*B+(size_t)i*B] : &c[(size_t)i*B];
		for (int j = 0; j < B; ++j)
			out[(size_t)i*B+j] = out[(size_t)i*B+j] ^ cc[j] ^ pad[j];   // accumulate
	}
}

// XOR-shares of s*d (s a shared bit per record, d a shared B-block string), written
// into tout. The diagonal seeds tout, the receive accumulates into it, and the send
// takes the correlation d directly -- so R is the only extra layer-sized buffer.
inline void mul_ss(int party, emp::OT* ots, emp::OT* otr, emp::IOChannel* io,
                   const bool* s, const emp::block* d, int M, int B, emp::block* tout) {
	const size_t MB = (size_t)M*B;
	for (size_t k = 0; k < MB; ++k) tout[k] = emp::zero_block;
	for (int i = 0; i < M; ++i) if (s[i])
		for (int j = 0; j < B; ++j) tout[(size_t)i*B+j] = d[(size_t)i*B+j];   // diagonal
	std::vector<emp::block> R(MB);
	emp::PRG().random_block(R.data(), MB);
	if (party == emp::ALICE) {
		str_ot_recv(otr, io, s, M, B, tout);            // tout ^= peer_R ^ s0*d1
		str_ot_send(ots, io, R.data(), d, M, B);        // m0=R, m1=R^d
	} else {
		str_ot_send(ots, io, R.data(), d, M, B);
		str_ot_recv(otr, io, s, M, B, tout);            // tout ^= peer_R ^ s1*d0
	}
	for (size_t k = 0; k < MB; ++k) tout[k] = tout[k] ^ R[k];   // tout ^= own_R
}
inline void cond_swap(int party, emp::OT* ots, emp::OT* otr, emp::IOChannel* io,
                      emp::block* L, emp::block* R, const bool* s, int M, int B) {
	const size_t MB = (size_t)M*B;
	std::vector<emp::block> d(MB), t(MB);
	for (size_t k = 0; k < MB; ++k) d[k] = L[k] ^ R[k];
	mul_ss(party, ots, otr, io, s, d.data(), M, B, t.data());
	for (size_t k = 0; k < MB; ++k) { L[k] = L[k] ^ t[k]; R[k] = R[k] ^ t[k]; }
}

// Batcher odd-even mergesort network, grouped into parallel layers.
inline std::vector<std::vector<std::pair<int,int>>> batcher_layers(int n) {
	std::vector<std::vector<std::pair<int,int>>> ls;
	for (int p = 1; p < n; p *= 2) for (int k = p; k >= 1; k /= 2) {
		std::vector<std::pair<int,int>> L;
		for (int j = k % p; j + k < n; j += 2*k) for (int i = 0; i < k && i+j+k < n; ++i)
			if (((i+j)/(2*p)) == ((i+j+k)/(2*p))) L.push_back({i+j, i+j+k});
		if (!L.empty()) ls.push_back(std::move(L));
	}
	return ls;
}

// In-place hybrid join.
//   sess    : the garbled-circuit session owning the key wires.
//   K[i]    : garbled composite key (id<<1)|src (src=0 table-1, 1 table-2).
//   rec     : this party's XOR-SS record share, N records of (pay1_w+pay2_w)
//             blocks: first pay1_w = pay1 (table-1 payload), next pay2_w = pay2
//             (table-2 payload). The two payload widths may differ.
//   On return, rec holds the masked, blank-padded one-to-many join (XOR-SS):
//   a matched table-2 row -> (matched table-1 pay1 | its pay2); else zero.
inline void hybrid_join(emp::SH2PCSession& sess, int party,
                        emp::IOChannel* gc_io, emp::OT* ots, emp::OT* otr,
                        emp::IOChannel* ot_io, std::vector<KeyT>& K,
                        std::vector<emp::block>& rec, int N, int pay1_w, int pay2_w) {
	using namespace emp;
	Ctx& ctx = sess.ctx();
	const int Brec = pay1_w + pay2_w;
	const int KW = (int)K[0].w.size();
	const KeyT zerokey = KeyT::constant(ctx, KW, 0);

	// Phase 1: sort by K (garbled), carry rec (XOR-SS via cond_swap), per layer.
	for (auto& Lr : batcher_layers(N)) {
		int Kc = (int)Lr.size();
		std::vector<uint8_t> s(Kc);
		std::vector<block> L((size_t)Kc*Brec), Rr((size_t)Kc*Brec);
		for (int c = 0; c < Kc; ++c) {
			int i = Lr[c].first, j = Lr[c].second;
			SBit oo = K[j] < K[i];
			s[c] = sess.reveal(oo, XOR).value() ? 1 : 0;
			KeyT ni = K[i].select(oo, K[j]);   // oo ? K[j] : K[i]
			KeyT nj = K[j].select(oo, K[i]);   // oo ? K[i] : K[j]
			K[i] = ni; K[j] = nj;
			std::memcpy(&L[(size_t)c*Brec], &rec[(size_t)i*Brec], Brec*sizeof(block));
			std::memcpy(&Rr[(size_t)c*Brec], &rec[(size_t)j*Brec], Brec*sizeof(block));
		}
		gc_io->flush();
		cond_swap(party, ots, otr, ot_io, L.data(), Rr.data(), (const bool*)s.data(), Kc, Brec);
		for (int c = 0; c < Kc; ++c) {
			std::memcpy(&rec[(size_t)Lr[c].first*Brec],  &L[(size_t)c*Brec], Brec*sizeof(block));
			std::memcpy(&rec[(size_t)Lr[c].second*Brec], &Rr[(size_t)c*Brec], Brec*sizeof(block));
		}
	}

	// Phase 2 (GC): control bits from sorted keys, exported as XOR-shares.
	std::vector<SBit> srcb(N), isA(N), same(N), valid(N), matched(N), prop(N);
	for (int i = 0; i < N; ++i) { srcb[i] = K[i][0]; isA[i] = !srcb[i]; }
	same[0] = SBit::constant(ctx, false);
	for (int i = 1; i < N; ++i) {
		KeyT d = K[i] ^ K[i-1]; d.w[0] = ctx.public_bit(false);   // ignore src bit
		same[i] = (d == zerokey);
	}
	valid[0] = isA[0];
	// valid = isA ? true : (same ? valid_prev : false)  ==  isA | (same & valid_prev)
	for (int i = 1; i < N; ++i)
		valid[i] = isA[i] | (same[i] & valid[i-1]);
	for (int i = 0; i < N; ++i) matched[i] = srcb[i] & valid[i];
	prop[0] = SBit::constant(ctx, false);
	for (int i = 1; i < N; ++i) prop[i] = srcb[i] & same[i];   // propagate iff (!isA) & sameId
	std::vector<uint8_t> isA_s(N), matched_s(N);
	for (int i = 0; i < N; ++i) {
		isA_s[i]     = sess.reveal(isA[i], XOR).value();
		matched_s[i] = sess.reveal(matched[i], XOR).value();
	}
	std::vector<std::vector<uint8_t>> ad;
	{ std::vector<SBit> A = prop;
	  for (int d = 1; d < N; d *= 2) {
		std::vector<uint8_t> a(N); for (int i = 0; i < N; ++i) a[i] = sess.reveal(A[i], XOR).value();
		ad.push_back(a);
		std::vector<SBit> nA = A; for (int i = d; i < N; ++i) nA[i] = A[i] & A[i-d]; A = nA;
	  } }
	gc_io->flush();

	// Phase 2 (OT): fill-down -- propagate pay1 down each id-block (segmented scan).
	// Only the pay1 slot (first pay1_w blocks) is touched; pay2 stays per-row.
	std::vector<block> P1((size_t)N*pay1_w), Bc((size_t)N*pay1_w);
	for (int i = 0; i < N; ++i) std::memcpy(&P1[(size_t)i*pay1_w], &rec[(size_t)i*Brec], pay1_w*sizeof(block));
	mul_ss(party, ots, otr, ot_io, (const bool*)isA_s.data(), P1.data(), N, pay1_w, Bc.data());  // b[i]=isA?pay1:0
	int li = 0;
	for (int d = 1; d < N; d *= 2, ++li) {
		int M = N - d;
		std::vector<block> t((size_t)M*pay1_w);
		mul_ss(party, ots, otr, ot_io, (const bool*)&ad[li][d], Bc.data(), M, pay1_w, t.data());
		for (int i = d; i < N; ++i) for (int c = 0; c < pay1_w; ++c)
			Bc[(size_t)i*pay1_w+c] = t[(size_t)(i-d)*pay1_w+c] ^ Bc[(size_t)i*pay1_w+c];
	}
	for (int i = 0; i < N; ++i) std::memcpy(&rec[(size_t)i*Brec], &Bc[(size_t)i*pay1_w], pay1_w*sizeof(block));

	// Phase 3 (OT): blank-mask -- keep only matched table-2 rows.
	std::vector<block> masked((size_t)N*Brec);
	mul_ss(party, ots, otr, ot_io, (const bool*)matched_s.data(), rec.data(), N, Brec, masked.data());
	rec.swap(masked);
}

// OT-based B2A: convert this party's boolean (XOR) share of each 64-bit value to
// an additive share (a0 + a1 = value mod 2^64). The payload is NEVER garbled --
// v = V0 + V1 - 2*sum_j 2^j*(v0[j] & v1[j]); only the bit-products need one 1-of-2
// OT each (Alice sender, Bob receiver). Processed in chunks of `cvals` values so
// the transient OT message buffer stays bounded (cvals tunes memory<->rounds).
inline void hybrid_to_additive_shares(int party, emp::OT* ots, emp::OT* otr,
                                      emp::IOChannel* io, const std::vector<emp::block>& masked,
                                      int N, int valcols, std::vector<std::vector<int64_t>>& shares,
                                      int cvals = 256) {
	using emp::block; using emp::PRG; using emp::makeBlock;
	(void)io;
	const int T = N * valcols;
	std::vector<uint64_t> v(T), acc(T);
	for (int k = 0; k < T; ++k) v[k] = ((const uint64_t*)&masked[(size_t)k])[0];
	for (int base = 0; base < T; base += cvals) {
		const int cv = std::min(cvals, T - base), n = cv * 64;
		if (party == emp::ALICE) {                                   // OT sender
			std::vector<uint64_t> r(n);
			PRG().random_data_unaligned(r.data(), (size_t)n * sizeof(uint64_t));
			std::vector<block> m0(n), m1(n);
			for (int c = 0; c < cv; ++c) { uint64_t val = v[base + c];
				for (int j = 0; j < 64; ++j) { int i = c*64 + j;
					m0[i] = makeBlock(0, r[i]);
					m1[i] = makeBlock(0, r[i] + (((val >> j) & 1) ? (1ull << j) : 0ull)); } }
			ots->send(m0.data(), m1.data(), n);
			for (int c = 0; c < cv; ++c) { uint64_t sr = 0;
				for (int j = 0; j < 64; ++j) sr += r[c*64 + j];
				acc[base + c] = v[base + c] + 2 * sr; }                // a0 = V0 + 2*sum r
		} else {                                                     // OT receiver
			std::vector<uint8_t> ch(n);
			for (int c = 0; c < cv; ++c) { uint64_t val = v[base + c];
				for (int j = 0; j < 64; ++j) ch[c*64 + j] = (uint8_t)((val >> j) & 1); }
			std::vector<block> out(n);
			otr->recv(out.data(), reinterpret_cast<const bool*>(ch.data()), n);
			for (int c = 0; c < cv; ++c) { uint64_t sm = 0;
				for (int j = 0; j < 64; ++j) sm += ((const uint64_t*)&out[c*64 + j])[0];
				acc[base + c] = v[base + c] - 2 * sm; }                // a1 = V1 - 2*sum m
		}
	}
	shares.assign(N, std::vector<int64_t>(valcols, 0));
	for (int k = 0; k < T; ++k) shares[k / valcols][k % valcols] = (int64_t)acc[k];
}

}  // namespace sdsp
#endif  // SDSP_HYBRID_JOIN_H
