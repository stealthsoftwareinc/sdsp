#include "common.h"

#include <cmath>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <random>
#include <sstream>
#include <stdexcept>

namespace xtx {

namespace {

std::ifstream& UrandomStream() {
  static std::ifstream urandom("/dev/urandom", std::ios::binary);
  return urandom;
}

}  // namespace

Matrix::Matrix(std::uint64_t rows, std::uint64_t cols)
    : shape{rows, cols}, data(rows * cols, 0) {}

Matrix::Matrix(MatrixShape shape_in, std::vector<std::uint64_t> values)
    : shape(shape_in), data(std::move(values)) {
  Check(data.size() == shape.numel(), "matrix data size does not match shape");
}

std::uint64_t& Matrix::operator()(std::uint64_t r, std::uint64_t c) {
  return data.at(r * shape.cols + c);
}

const std::uint64_t& Matrix::operator()(std::uint64_t r,
                                        std::uint64_t c) const {
  return data.at(r * shape.cols + c);
}

Vector::Vector(std::uint64_t size_in) : size(size_in), data(size_in, 0) {}

Vector::Vector(std::uint64_t size_in, std::vector<std::uint64_t> values)
    : size(size_in), data(std::move(values)) {
  Check(data.size() == size, "vector data size does not match length");
}

std::uint64_t& Vector::operator()(std::uint64_t i) { return data.at(i); }

const std::uint64_t& Vector::operator()(std::uint64_t i) const {
  return data.at(i);
}

[[noreturn]] void Fail(const std::string& message) {
  throw std::runtime_error(message);
}

void Check(bool condition, const std::string& message) {
  if (!condition) {
    Fail(message);
  }
}

Matrix Transpose(const Matrix& in) {
  Matrix out(in.shape.cols, in.shape.rows);
  for (std::uint64_t r = 0; r < in.shape.rows; ++r) {
    for (std::uint64_t c = 0; c < in.shape.cols; ++c) {
      out(c, r) = in(r, c);
    }
  }
  return out;
}

Matrix MatrixAdd(const Matrix& a, const Matrix& b) {
  Check(a.shape.rows == b.shape.rows && a.shape.cols == b.shape.cols,
        "matrix add shape mismatch");
  Matrix out(a.shape.rows, a.shape.cols);
  for (std::size_t i = 0; i < a.data.size(); ++i) {
    out.data[i] = a.data[i] + b.data[i];
  }
  return out;
}

Matrix MatrixSub(const Matrix& a, const Matrix& b) {
  Check(a.shape.rows == b.shape.rows && a.shape.cols == b.shape.cols,
        "matrix sub shape mismatch");
  Matrix out(a.shape.rows, a.shape.cols);
  for (std::size_t i = 0; i < a.data.size(); ++i) {
    out.data[i] = a.data[i] - b.data[i];
  }
  return out;
}

Vector VectorAdd(const Vector& a, const Vector& b) {
  Check(a.size == b.size, "vector add size mismatch");
  Vector out(a.size);
  for (std::size_t i = 0; i < a.data.size(); ++i) {
    out.data[i] = a.data[i] + b.data[i];
  }
  return out;
}

Vector VectorSub(const Vector& a, const Vector& b) {
  Check(a.size == b.size, "vector sub size mismatch");
  Vector out(a.size);
  for (std::size_t i = 0; i < a.data.size(); ++i) {
    out.data[i] = a.data[i] - b.data[i];
  }
  return out;
}

Matrix MatrixMulMod(const Matrix& a, const Matrix& b) {
  Check(a.shape.cols == b.shape.rows, "matrix multiply shape mismatch");
  Matrix out(a.shape.rows, b.shape.cols);
  for (std::uint64_t i = 0; i < a.shape.rows; ++i) {
    for (std::uint64_t k = 0; k < a.shape.cols; ++k) {
      const std::uint64_t aik = a(i, k);
      for (std::uint64_t j = 0; j < b.shape.cols; ++j) {
        const unsigned __int128 prod =
            static_cast<unsigned __int128>(aik) * b(k, j);
        out(i, j) += static_cast<std::uint64_t>(prod);
      }
    }
  }
  return out;
}

Vector MatrixVectorMulMod(const Matrix& a, const Vector& b) {
  Check(a.shape.cols == b.size, "matrix-vector multiply shape mismatch");
  Vector out(a.shape.rows);
  for (std::uint64_t i = 0; i < a.shape.rows; ++i) {
    std::uint64_t acc = 0;
    for (std::uint64_t k = 0; k < a.shape.cols; ++k) {
      const unsigned __int128 prod =
          static_cast<unsigned __int128>(a(i, k)) * b(k);
      acc += static_cast<std::uint64_t>(prod);
    }
    out(i) = acc;
  }
  return out;
}

std::uint64_t TruncateShare(std::uint64_t x, std::uint32_t bits) {
  if (bits == 0) {
    return x;
  }
  Check(bits < 64, "truncate bits must be in [0, 63]");
  const bool negative = (x >> 63) != 0;
  if (!negative) {
    return x >> bits;
  }

  const std::uint64_t magnitude = static_cast<std::uint64_t>(0) - x;
  const std::uint64_t truncated_mag = magnitude >> bits;
  return static_cast<std::uint64_t>(0) - truncated_mag;
}

Matrix TruncateMatrixShares(const Matrix& in, std::uint32_t bits) {
  Matrix out(in.shape.rows, in.shape.cols);
  for (std::size_t i = 0; i < in.data.size(); ++i) {
    out.data[i] = TruncateShare(in.data[i], bits);
  }
  return out;
}

Vector TruncateVectorShares(const Vector& in, std::uint32_t bits) {
  Vector out(in.size);
  for (std::size_t i = 0; i < in.data.size(); ++i) {
    out.data[i] = TruncateShare(in.data[i], bits);
  }
  return out;
}

std::int64_t AsSigned(std::uint64_t x) {
  std::int64_t out = 0;
  static_assert(sizeof(out) == sizeof(x), "unexpected integer size");
  std::memcpy(&out, &x, sizeof(x));
  return out;
}

double DecodeFixed(std::uint64_t x, std::uint32_t frac_bits) {
  const double scale = static_cast<double>(std::uint64_t{1} << frac_bits);
  return static_cast<double>(AsSigned(x)) / scale;
}

std::uint64_t EncodeFixed(double x, std::uint32_t frac_bits) {
  const long double scale = static_cast<long double>(std::uint64_t{1} << frac_bits);
  const long double scaled = std::llround(x * scale);
  const auto signed_value = static_cast<std::int64_t>(scaled);
  std::uint64_t out = 0;
  static_assert(sizeof(out) == sizeof(signed_value), "unexpected integer size");
  std::memcpy(&out, &signed_value, sizeof(out));
  return out;
}

std::uint64_t RandomU64() {
  std::uint64_t out = 0;
  auto& urandom = UrandomStream();
  if (urandom.good()) {
    urandom.read(reinterpret_cast<char*>(&out), sizeof(out));
    if (urandom.gcount() == static_cast<std::streamsize>(sizeof(out))) {
      return out;
    }
  }

  static std::mt19937_64 gen(std::random_device{}());
  return gen();
}

void FillRandom(std::vector<std::uint64_t>* out) {
  Check(out != nullptr, "null output passed to FillRandom");
  for (auto& value : *out) {
    value = RandomU64();
  }
}

Matrix RandomMatrix(std::uint64_t rows, std::uint64_t cols) {
  Matrix out(rows, cols);
  FillRandom(&out.data);
  return out;
}

Vector RandomVector(std::uint64_t size) {
  Vector out(size);
  FillRandom(&out.data);
  return out;
}

std::pair<Matrix, Matrix> RandomSharesForMatrix(const Matrix& clear) {
  Matrix first = RandomMatrix(clear.shape.rows, clear.shape.cols);
  Matrix second(clear.shape.rows, clear.shape.cols);
  for (std::size_t i = 0; i < clear.data.size(); ++i) {
    second.data[i] = clear.data[i] - first.data[i];
  }
  return {std::move(first), std::move(second)};
}

std::pair<Vector, Vector> RandomSharesForVector(const Vector& clear) {
  Vector first = RandomVector(clear.size);
  Vector second(clear.size);
  for (std::size_t i = 0; i < clear.data.size(); ++i) {
    second.data[i] = clear.data[i] - first.data[i];
  }
  return {std::move(first), std::move(second)};
}

void PrintMatrixAsFixed(const Matrix& m, const std::string& name,
                        std::uint32_t frac_bits) {
  std::cout << name << " (" << m.shape.rows << "x" << m.shape.cols << ")\n";
  std::cout << std::fixed << std::setprecision(6);
  for (std::uint64_t r = 0; r < m.shape.rows; ++r) {
    for (std::uint64_t c = 0; c < m.shape.cols; ++c) {
      std::cout << std::setw(12) << DecodeFixed(m(r, c), frac_bits);
    }
    std::cout << '\n';
  }
}

void PrintVectorAsFixed(const Vector& v, const std::string& name,
                        std::uint32_t frac_bits) {
  std::cout << name << " (" << v.size << ")\n";
  std::cout << std::fixed << std::setprecision(6);
  for (std::uint64_t i = 0; i < v.size; ++i) {
    std::cout << std::setw(12) << DecodeFixed(v(i), frac_bits) << '\n';
  }
}

}  // namespace xtx
