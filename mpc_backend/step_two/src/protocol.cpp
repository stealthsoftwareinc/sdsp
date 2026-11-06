#include "protocol.h"

#include <iostream>

namespace xtx {

namespace {

Matrix PadMatrix(const Matrix& in, std::uint64_t rows, std::uint64_t cols) {
  Check(in.shape.rows <= rows && in.shape.cols <= cols,
        "cannot pad matrix to a smaller shape");
  Matrix out(rows, cols);
  for (std::uint64_t r = 0; r < in.shape.rows; ++r) {
    for (std::uint64_t c = 0; c < in.shape.cols; ++c) {
      out(r, c) = in(r, c);
    }
  }
  return out;
}

Vector PadVector(const Vector& in, std::uint64_t size) {
  Check(in.size <= size, "cannot pad vector to a smaller size");
  Vector out(size);
  for (std::uint64_t i = 0; i < in.size; ++i) {
    out(i) = in(i);
  }
  return out;
}

Matrix CropMatrix(const Matrix& in, std::uint64_t rows, std::uint64_t cols) {
  Check(rows <= in.shape.rows && cols <= in.shape.cols,
        "cannot crop matrix to a larger shape");
  Matrix out(rows, cols);
  for (std::uint64_t r = 0; r < rows; ++r) {
    for (std::uint64_t c = 0; c < cols; ++c) {
      out(r, c) = in(r, c);
    }
  }
  return out;
}

Vector CropVector(const Vector& in, std::uint64_t size) {
  Check(size <= in.size, "cannot crop vector to a larger size");
  Vector out(size);
  for (std::uint64_t i = 0; i < size; ++i) {
    out(i) = in(i);
  }
  return out;
}

Matrix VectorToColumnMatrix(const Vector& v) {
  Matrix out(v.size, 1);
  out.data = v.data;
  return out;
}

Vector ColumnMatrixToVector(const Matrix& m) {
  Check(m.shape.cols == 1, "expected a column matrix");
  return Vector(m.shape.rows, m.data);
}

}  // namespace

ProtocolOutputs RunCorrelatedXtXXtYProtocol(const ProtocolInputs& in,
                                            Channel* channel,
                                            bool verbose) {
  Check(channel != nullptr, "channel must not be null");
  Check(in.party_id == 0 || in.party_id == 1, "party_id must be 0 or 1");
  Check(in.x_share.shape.rows == in.y_share.size,
        "X and y dimensions do not match");
  Check(in.triple_share.x_rows >= in.x_share.shape.rows,
        "triple x_rows is smaller than X rows");
  Check(in.triple_share.x_cols >= in.x_share.shape.cols,
        "triple x_cols is smaller than X cols");

  const std::vector<std::uint64_t> local_shape = {
      in.x_share.shape.rows, in.x_share.shape.cols, in.triple_share.x_rows,
      in.triple_share.x_cols};
  std::vector<std::uint64_t> peer_shape;
  channel->ExchangeU64Vector(local_shape, &peer_shape, in.party_id);
  Check(peer_shape.size() == local_shape.size(),
        "peer shape message size mismatch");
  Check(peer_shape[0] == local_shape[0] && peer_shape[1] == local_shape[1],
        "party input dimensions do not match");
  Check(peer_shape[2] == local_shape[2] && peer_shape[3] == local_shape[3],
        "party triple dimensions do not match");

  const std::uint64_t output_dim = in.x_share.shape.cols;
  // Oversized triples are consumed by padding inputs with zero shares. Cropping
  // the triple itself would leave C_x/C_y inconsistent for smaller row counts.
  const Matrix x_share =
      PadMatrix(in.x_share, in.triple_share.x_rows, in.triple_share.x_cols);
  const Vector y_share = PadVector(in.y_share, in.triple_share.x_rows);

  const Matrix xt_share = Transpose(x_share);
  const Matrix open_e_local = MatrixSub(xt_share, in.triple_share.a_xt);
  const Matrix open_fx_local = MatrixSub(x_share, in.triple_share.b_x);
  const Vector open_fy_local = VectorSub(y_share, in.triple_share.b_y);

  if (verbose) {
    std::cerr << "Party " << in.party_id << ": exchanging Beaver openings\n";
  }

  std::vector<std::uint64_t> open_e_peer;
  std::vector<std::uint64_t> open_fx_peer;
  std::vector<std::uint64_t> open_fy_peer;

  channel->ExchangeU64Vector(open_e_local.data, &open_e_peer, in.party_id);
  channel->ExchangeU64Vector(open_fx_local.data, &open_fx_peer, in.party_id);
  channel->ExchangeU64Vector(open_fy_local.data, &open_fy_peer, in.party_id);

  Check(open_e_peer.size() == open_e_local.data.size(), "peer E size mismatch");
  Check(open_fx_peer.size() == open_fx_local.data.size(), "peer Fx size mismatch");
  Check(open_fy_peer.size() == open_fy_local.data.size(), "peer Fy size mismatch");

  Matrix open_e(open_e_local.shape, open_e_local.data);
  Matrix open_fx(open_fx_local.shape, open_fx_local.data);
  Vector open_fy(open_fy_local.size, open_fy_local.data);
  for (std::size_t i = 0; i < open_e.data.size(); ++i) {
    open_e.data[i] += open_e_peer[i];
  }
  for (std::size_t i = 0; i < open_fx.data.size(); ++i) {
    open_fx.data[i] += open_fx_peer[i];
  }
  for (std::size_t i = 0; i < open_fy.data.size(); ++i) {
    open_fy.data[i] += open_fy_peer[i];
  }

  if (verbose) {
    std::cerr << "Party " << in.party_id
              << ": computing raw matrix products and local truncation\n";
  }

  Matrix xtx_raw = MatrixAdd(MatrixMulMod(open_e, in.triple_share.b_x),
                             MatrixMulMod(in.triple_share.a_xt, open_fx));
  xtx_raw = MatrixAdd(xtx_raw, in.triple_share.c_x);
  if (in.party_id == 1) {
    xtx_raw = MatrixAdd(xtx_raw, MatrixMulMod(open_e, open_fx));
  }

  Vector xty_raw = VectorAdd(MatrixVectorMulMod(open_e, in.triple_share.b_y),
                             MatrixVectorMulMod(in.triple_share.a_xt, open_fy));
  xty_raw = VectorAdd(xty_raw, in.triple_share.c_y);
  if (in.party_id == 1) {
    xty_raw = VectorAdd(
        xty_raw,
        ColumnMatrixToVector(MatrixMulMod(open_e, VectorToColumnMatrix(open_fy))));
  }

  ProtocolOutputs out;
  out.xtx_share =
      CropMatrix(TruncateMatrixShares(xtx_raw, kFractionalBits), output_dim,
                 output_dim);
  out.xty_share =
      CropVector(TruncateVectorShares(xty_raw, kFractionalBits), output_dim);

  return out;
}

}  // namespace xtx

