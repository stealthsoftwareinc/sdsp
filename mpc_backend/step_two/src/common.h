#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace xtx {

constexpr std::uint32_t kFractionalBits = 20;
constexpr const char* kTripleMagic = "CBT1";
constexpr std::uint64_t kTripleVersion = 1;

struct MatrixShape {
  std::uint64_t rows = 0;
  std::uint64_t cols = 0;

  std::uint64_t numel() const { return rows * cols; }
};

struct Matrix {
  MatrixShape shape;
  std::vector<std::uint64_t> data;

  Matrix() = default;
  Matrix(std::uint64_t rows, std::uint64_t cols);
  Matrix(MatrixShape shape_in, std::vector<std::uint64_t> values);

  std::uint64_t& operator()(std::uint64_t r, std::uint64_t c);
  const std::uint64_t& operator()(std::uint64_t r, std::uint64_t c) const;
};

struct Vector {
  std::uint64_t size = 0;
  std::vector<std::uint64_t> data;

  Vector() = default;
  explicit Vector(std::uint64_t size_in);
  Vector(std::uint64_t size_in, std::vector<std::uint64_t> values);

  std::uint64_t& operator()(std::uint64_t i);
  const std::uint64_t& operator()(std::uint64_t i) const;
};

struct CorrelatedTripleShare {
  std::uint64_t x_rows = 0;
  std::uint64_t x_cols = 0;
  Matrix a_xt;   // x_cols x x_rows
  Matrix b_x;    // x_rows x x_cols
  Matrix c_x;    // x_cols x x_cols
  Vector b_y;    // x_rows
  Vector c_y;    // x_cols
};

[[noreturn]] void Fail(const std::string& message);
void Check(bool condition, const std::string& message);

Matrix Transpose(const Matrix& in);
Matrix MatrixAdd(const Matrix& a, const Matrix& b);
Matrix MatrixSub(const Matrix& a, const Matrix& b);
Vector VectorAdd(const Vector& a, const Vector& b);
Vector VectorSub(const Vector& a, const Vector& b);
Matrix MatrixMulMod(const Matrix& a, const Matrix& b);
Vector MatrixVectorMulMod(const Matrix& a, const Vector& b);
Matrix TruncateMatrixShares(const Matrix& in, std::uint32_t bits);
Vector TruncateVectorShares(const Vector& in, std::uint32_t bits);
std::uint64_t TruncateShare(std::uint64_t x, std::uint32_t bits);

double DecodeFixed(std::uint64_t x, std::uint32_t frac_bits = kFractionalBits);
std::uint64_t EncodeFixed(double x, std::uint32_t frac_bits = kFractionalBits);
std::int64_t AsSigned(std::uint64_t x);

std::uint64_t RandomU64();
void FillRandom(std::vector<std::uint64_t>* out);
Matrix RandomMatrix(std::uint64_t rows, std::uint64_t cols);
Vector RandomVector(std::uint64_t size);

std::pair<Matrix, Matrix> RandomSharesForMatrix(const Matrix& clear);
std::pair<Vector, Vector> RandomSharesForVector(const Vector& clear);

void PrintMatrixAsFixed(const Matrix& m, const std::string& name,
                        std::uint32_t frac_bits = kFractionalBits);
void PrintVectorAsFixed(const Vector& v, const std::string& name,
                        std::uint32_t frac_bits = kFractionalBits);

}  // namespace xtx
