#include "io.h"

#include <fstream>
#include <vector>

namespace xtx {

namespace {

std::uint64_t ReadU64Le(std::istream& in) {
  unsigned char buf[8] = {0};
  in.read(reinterpret_cast<char*>(buf), 8);
  Check(in.good(), "failed to read uint64 from stream");
  std::uint64_t value = 0;
  for (int i = 7; i >= 0; --i) {
    value = (value << 8) | buf[i];
  }
  return value;
}

void WriteU64Le(std::ostream& out, std::uint64_t value) {
  unsigned char buf[8] = {0};
  for (int i = 0; i < 8; ++i) {
    buf[i] = static_cast<unsigned char>(value & 0xFFu);
    value >>= 8;
  }
  out.write(reinterpret_cast<const char*>(buf), 8);
  Check(out.good(), "failed to write uint64 to stream");
}

void WriteRawVector(std::ostream& out, const std::vector<std::uint64_t>& values) {
  for (std::uint64_t value : values) {
    WriteU64Le(out, value);
  }
}

std::vector<std::uint64_t> ReadRawVector(std::istream& in, std::uint64_t count) {
  std::vector<std::uint64_t> out(count);
  for (std::uint64_t i = 0; i < count; ++i) {
    out[i] = ReadU64Le(in);
  }
  return out;
}

}  // namespace

Matrix ReadMatrixShareFile(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  Check(in.good(), "failed to open matrix share file: " + path);

  const std::uint64_t rows = ReadU64Le(in);
  const std::uint64_t cols = ReadU64Le(in);
  Matrix out(rows, cols);
  out.data = ReadRawVector(in, rows * cols);

  Check(in.peek() == std::ifstream::traits_type::eof(),
        "matrix share file has trailing bytes: " + path);
  return out;
}

Vector ReadVectorShareFile(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  Check(in.good(), "failed to open vector share file: " + path);

  const std::uint64_t rows = ReadU64Le(in);
  const std::uint64_t cols = ReadU64Le(in);
  Check(cols == 1, "vector share file must have cols == 1: " + path);

  Vector out(rows);
  out.data = ReadRawVector(in, rows);

  Check(in.peek() == std::ifstream::traits_type::eof(),
        "vector share file has trailing bytes: " + path);
  return out;
}

void WriteMatrixShareFile(const std::string& path, const Matrix& matrix) {
  std::ofstream out(path, std::ios::binary);
  Check(out.good(), "failed to open matrix share output file: " + path);

  WriteU64Le(out, matrix.shape.rows);
  WriteU64Le(out, matrix.shape.cols);
  WriteRawVector(out, matrix.data);
}

void WriteVectorShareFile(const std::string& path, const Vector& vector) {
  std::ofstream out(path, std::ios::binary);
  Check(out.good(), "failed to open vector share output file: " + path);

  WriteU64Le(out, vector.size); // rows
  WriteU64Le(out, 1); // cols
  WriteRawVector(out, vector.data);
}

CorrelatedTripleShare ReadTripleShareFile(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  Check(in.good(), "failed to open triple share file: " + path);

  char magic[4] = {0, 0, 0, 0};
  in.read(magic, 4);
  Check(in.good(), "failed to read triple file magic from: " + path);
  Check(std::string(magic, 4) == kTripleMagic,
        "triple file magic mismatch: " + path);

  const std::uint64_t version = ReadU64Le(in);
  Check(version == kTripleVersion, "unsupported triple file version in: " + path);

  CorrelatedTripleShare triple;
  triple.x_rows = ReadU64Le(in);
  triple.x_cols = ReadU64Le(in);

  triple.a_xt = Matrix(triple.x_cols, triple.x_rows);
  triple.a_xt.data = ReadRawVector(in, triple.a_xt.shape.numel());

  triple.b_x = Matrix(triple.x_rows, triple.x_cols);
  triple.b_x.data = ReadRawVector(in, triple.b_x.shape.numel());

  triple.c_x = Matrix(triple.x_cols, triple.x_cols);
  triple.c_x.data = ReadRawVector(in, triple.c_x.shape.numel());

  triple.b_y = Vector(triple.x_rows);
  triple.b_y.data = ReadRawVector(in, triple.b_y.size);

  triple.c_y = Vector(triple.x_cols);
  triple.c_y.data = ReadRawVector(in, triple.c_y.size);

  Check(in.peek() == std::ifstream::traits_type::eof(),
        "triple share file has trailing bytes: " + path);
  return triple;
}

void WriteTripleShareFile(const std::string& path,
                          const CorrelatedTripleShare& triple) {
  std::ofstream out(path, std::ios::binary);
  Check(out.good(), "failed to open triple share output file: " + path);

  out.write(kTripleMagic, 4);
  Check(out.good(), "failed to write triple magic to: " + path);
  WriteU64Le(out, kTripleVersion);
  WriteU64Le(out, triple.x_rows);
  WriteU64Le(out, triple.x_cols);
  WriteRawVector(out, triple.a_xt.data);
  WriteRawVector(out, triple.b_x.data);
  WriteRawVector(out, triple.c_x.data);
  WriteRawVector(out, triple.b_y.data);
  WriteRawVector(out, triple.c_y.data);
}

void WriteOutputForStep3(const std::string& path, const Matrix& a_share,
                         const Vector& b_share) {
  Check(a_share.shape.rows == a_share.shape.cols,
        "A share must be square for step-3 output");
  Check(a_share.shape.rows == b_share.size,
        "A share and b share dimension mismatch for step-3 output");

  std::ofstream out(path, std::ios::binary);
  Check(out.good(), "failed to open output file for step-3: " + path);

  WriteU64Le(out, a_share.shape.rows);
  WriteRawVector(out, a_share.data);
  WriteRawVector(out, b_share.data);
}

}  // namespace xtx
