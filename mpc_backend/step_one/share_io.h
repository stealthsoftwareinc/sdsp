#ifndef SDSP_STEP_ONE_SHARE_IO_H
#define SDSP_STEP_ONE_SHARE_IO_H

// Non-circuit shared helpers for step_one: channel bring-up, the fixed-point
// scale constants, and binary/CSV-share I/O. None of this touches the
// garbled-circuit value layer, so it ports across the emp-sh2pc API change
// unchanged (TLSConfig's field names are stable).
//
// step_one runs the OT-payload hybrid join in hybrid_join.h and needs only this
// header.

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "emp-sh2pc/emp-sh2pc.h"

inline constexpr int value_bits = 64;
inline constexpr int scale = 20;

// ---------------------------------------------------------------------------
// Channel bring-up. When explicit cert/key/ca PEM paths are all supplied, the
// protocol runs over an mTLS TLSIO (both sides verify). Otherwise it falls back
// to a plain, unencrypted NetIO on the same host/port — no PKI, no /tmp
// handoff. ALICE is the server (listens, address == nullptr); BOB connects to
// alice_host.
// ---------------------------------------------------------------------------

// Build the mTLS TLSConfig from the three caller-supplied PEM paths.
inline emp::TLSConfig make_tls_cfg(int party,
                                   const char *cert,
                                   const char *key,
                                   const char *ca) {
	emp::TLSConfig cfg;
	cfg.is_tls_server = (party == emp::ALICE);
	cfg.cert_pem_path = cert;
	cfg.key_pem_path  = key;
	cfg.ca_pem_path   = ca;
	cfg.require_peer_cert    = true;   // mTLS — both sides verify
	cfg.insecure_skip_verify = false;
	return cfg;
}

// Returns a TLSIO when all three PEM paths are non-empty, else a plain NetIO.
// The concrete channel is owned by the returned unique_ptr; callers pass
// io.get() (an IOChannel*) to the session and OT instances.
inline std::unique_ptr<emp::IOChannel> make_io(
		int party, const char *alice_host, int port,
		const char *cert, const char *key, const char *ca) {
	const char *addr = (party == emp::ALICE) ? nullptr : alice_host;
	const bool use_tls = cert && cert[0] && key && key[0] && ca && ca[0];
	if (!use_tls) {
		return std::make_unique<emp::NetIO>(addr, port);
	}
	return std::make_unique<emp::TLSIO>(addr, port,
	                                    make_tls_cfg(party, cert, key, ca));
}

// ---------------------------------------------------------------------------
// Binary I/O for int64 matrices.
//   Format: [uint64 LE num_rows][uint64 LE num_cols][row-major int64 LE data]
// ---------------------------------------------------------------------------
inline void write_matrix_i64_binary(
		const std::string& filename,
		const std::vector<std::vector<int64_t>>& mat) {
	std::ofstream fout(filename, std::ios::binary);
	if (!fout) {
		throw std::runtime_error("Failed to open binary output file: " + filename);
	}

	const uint64_t num_rows = static_cast<uint64_t>(mat.size());
	const uint64_t num_cols = num_rows == 0 ? 0 : static_cast<uint64_t>(mat[0].size());

	for (size_t i = 1; i < mat.size(); ++i) {
		if (mat[i].size() != mat[0].size()) {
			throw std::runtime_error("write_matrix_i64_binary: ragged matrix");
		}
	}

	fout.write(reinterpret_cast<const char*>(&num_rows), sizeof(uint64_t));
	fout.write(reinterpret_cast<const char*>(&num_cols), sizeof(uint64_t));

	for (const auto& row : mat) {
		if (!row.empty()) {
			fout.write(reinterpret_cast<const char*>(row.data()),
			           sizeof(int64_t) * row.size());
		}
	}

	if (!fout) {
		throw std::runtime_error("Failed while writing binary file: " + filename);
	}
}

// Reads a file written by write_matrix_i64_binary. `data` is row-major
// with length num_rows*num_cols.
inline void read_matrix_i64_binary(
		const std::string& filename,
		uint64_t& num_rows,
		uint64_t& num_cols,
		std::vector<int64_t>& data) {
	std::ifstream fin(filename, std::ios::binary);
	if (!fin) {
		throw std::runtime_error("Failed to open binary input file: " + filename);
	}

	fin.read(reinterpret_cast<char*>(&num_rows), sizeof(uint64_t));
	fin.read(reinterpret_cast<char*>(&num_cols), sizeof(uint64_t));
	if (!fin) {
		throw std::runtime_error("Failed to read header: " + filename);
	}

	const size_t total = static_cast<size_t>(num_rows) * static_cast<size_t>(num_cols);
	data.assign(total, 0);
	if (total > 0) {
		fin.read(reinterpret_cast<char*>(data.data()),
		         sizeof(int64_t) * total);
		if (!fin) {
			throw std::runtime_error("Failed to read body: " + filename);
		}
	}
}

// Headerless variant. Dimensions are supplied by the caller, and the file is
// expected to contain exactly num_rows*num_cols little-endian int64 values.
inline void read_matrix_i64_binary_raw(
		const std::string& filename,
		uint64_t num_rows,
		uint64_t num_cols,
		std::vector<int64_t>& data) {
	std::ifstream fin(filename, std::ios::binary);
	if (!fin) {
		throw std::runtime_error("Failed to open raw binary input file: " + filename);
	}

	const size_t total = static_cast<size_t>(num_rows) * static_cast<size_t>(num_cols);
	data.assign(total, 0);
	if (total > 0) {
		fin.read(reinterpret_cast<char*>(data.data()),
		         sizeof(int64_t) * total);
		if (!fin) {
			throw std::runtime_error("Failed to read raw body: " + filename);
		}
	}

	if (fin.peek() != std::ifstream::traits_type::eof()) {
		throw std::runtime_error("Raw binary file has trailing bytes: " + filename);
	}
}

// ---------------------------------------------------------------------------
// Share-output writers.
// ---------------------------------------------------------------------------
inline void write_shares_to_file(
		const std::string& filename,
		const std::vector<std::vector<int64_t>>& shares) {
	std::ofstream fout(filename);
	if (!fout) {
		throw std::runtime_error("Failed to open output file: " + filename);
	}

	const size_t num_rows = shares.size();
	const size_t num_cols = (num_rows == 0 ? 0 : shares[0].size());

	for (size_t i = 1; i < num_rows; ++i) {
		if (shares[i].size() != num_cols) {
			throw std::runtime_error("write_shares_to_file: ragged matrix");
		}
	}

	fout << num_rows << " " << num_cols << "\n";
	for (size_t i = 0; i < num_rows; ++i) {
		for (size_t j = 0; j < num_cols; ++j) {
			if (j) fout << ", ";
			fout << shares[i][j];
		}
		fout << "\n";
	}
}

inline void split_shares_and_write_binary(
		const std::vector<std::vector<int64_t>>& shares,
		int index,
		const std::string& main_filename,
		const std::string& index_filename) {
	if (shares.empty()) {
		write_matrix_i64_binary(main_filename, {});
		write_matrix_i64_binary(index_filename, {});
		return;
	}

	const int num_rows = static_cast<int>(shares.size());
	const int num_cols = static_cast<int>(shares[0].size());

	for (int i = 1; i < num_rows; ++i) {
		if ((int)shares[i].size() != num_cols) {
			throw std::runtime_error("split_shares_and_write_binary: ragged matrix");
		}
	}

	if (index < 0 || index >= num_cols) {
		throw std::runtime_error("split_shares_and_write_binary: index out of range");
	}

	std::vector<std::vector<int64_t>> main_mat(
		num_rows, std::vector<int64_t>(num_cols - 1));
	std::vector<std::vector<int64_t>> index_mat(
		num_rows, std::vector<int64_t>(1));

	for (int i = 0; i < num_rows; ++i) {
		int out_j = 0;
		for (int j = 0; j < num_cols; ++j) {
			if (j == index) {
				index_mat[i][0] = shares[i][j];
			} else {
				main_mat[i][out_j++] = shares[i][j];
			}
		}
	}

	write_matrix_i64_binary(main_filename, main_mat);
	write_matrix_i64_binary(index_filename, index_mat);
}

#endif  // SDSP_STEP_ONE_SHARE_IO_H
