#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>

#include "common.h"
#include "io.h"

namespace fs = std::filesystem;

namespace {

void Usage(const char* argv0) {
  std::cerr << "Usage:\n"
            << "  " << argv0 << " --out-dir <directory>\n";
}

std::string NeedValue(int& i, int argc, char** argv) {
  if (i + 1 >= argc) {
    xtx::Fail(std::string("missing value for argument ") + argv[i]);
  }
  return argv[++i];
}

}  // namespace

int main(int argc, char** argv) {
  try {
    std::string out_dir;
    for (int i = 1; i < argc; ++i) {
      const std::string arg = argv[i];
      if (arg == "--out-dir") {
        out_dir = NeedValue(i, argc, argv);
      } else if (arg == "--help" || arg == "-h") {
        Usage(argv[0]);
        return 0;
      } else {
        xtx::Fail("unknown argument: " + arg);
      }
    }

    xtx::Check(!out_dir.empty(), "--out-dir is required");
    fs::create_directories(out_dir);

    xtx::Matrix x_clear(4, 2);
    x_clear(0, 0) = xtx::EncodeFixed(1.00);
    x_clear(0, 1) = xtx::EncodeFixed(2.00);
    x_clear(1, 0) = xtx::EncodeFixed(0.50);
    x_clear(1, 1) = xtx::EncodeFixed(-1.50);
    x_clear(2, 0) = xtx::EncodeFixed(2.00);
    x_clear(2, 1) = xtx::EncodeFixed(0.25);
    x_clear(3, 0) = xtx::EncodeFixed(-0.75);
    x_clear(3, 1) = xtx::EncodeFixed(1.25);

    xtx::Vector y_clear(4);
    y_clear(0) = xtx::EncodeFixed(1.50);
    y_clear(1) = xtx::EncodeFixed(-0.50);
    y_clear(2) = xtx::EncodeFixed(2.25);
    y_clear(3) = xtx::EncodeFixed(0.75);

    auto [x0, x1] = xtx::RandomSharesForMatrix(x_clear);
    auto [y0, y1] = xtx::RandomSharesForVector(y_clear);

    xtx::WriteMatrixShareFile((fs::path(out_dir) / "party0_X.bin").string(), x0);
    xtx::WriteMatrixShareFile((fs::path(out_dir) / "party1_X.bin").string(), x1);
    xtx::WriteVectorShareFile((fs::path(out_dir) / "party0_y.bin").string(), y0);
    xtx::WriteVectorShareFile((fs::path(out_dir) / "party1_y.bin").string(), y1);

    const xtx::Matrix a_xt = xtx::RandomMatrix(x_clear.shape.cols, x_clear.shape.rows);
    const xtx::Matrix b_x = xtx::RandomMatrix(x_clear.shape.rows, x_clear.shape.cols);
    const xtx::Vector b_y = xtx::RandomVector(y_clear.size);
    const xtx::Matrix c_x = xtx::MatrixMulMod(a_xt, b_x);
    const xtx::Vector c_y = xtx::MatrixVectorMulMod(a_xt, b_y);

    auto [a0, a1] = xtx::RandomSharesForMatrix(a_xt);
    auto [bx0, bx1] = xtx::RandomSharesForMatrix(b_x);
    auto [cx0, cx1] = xtx::RandomSharesForMatrix(c_x);
    auto [by0, by1] = xtx::RandomSharesForVector(b_y);
    auto [cy0, cy1] = xtx::RandomSharesForVector(c_y);

    xtx::CorrelatedTripleShare t0;
    t0.x_rows = x_clear.shape.rows;
    t0.x_cols = x_clear.shape.cols;
    t0.a_xt = std::move(a0);
    t0.b_x = std::move(bx0);
    t0.c_x = std::move(cx0);
    t0.b_y = std::move(by0);
    t0.c_y = std::move(cy0);

    xtx::CorrelatedTripleShare t1;
    t1.x_rows = x_clear.shape.rows;
    t1.x_cols = x_clear.shape.cols;
    t1.a_xt = std::move(a1);
    t1.b_x = std::move(bx1);
    t1.c_x = std::move(cx1);
    t1.b_y = std::move(by1);
    t1.c_y = std::move(cy1);

    xtx::WriteTripleShareFile((fs::path(out_dir) / "party0_triples.bin").string(), t0);
    xtx::WriteTripleShareFile((fs::path(out_dir) / "party1_triples.bin").string(), t1);

    const xtx::Matrix xtx_raw = xtx::MatrixMulMod(xtx::Transpose(x_clear), x_clear);
    const xtx::Vector xty_raw = xtx::MatrixVectorMulMod(xtx::Transpose(x_clear), y_clear);
    const xtx::Matrix xtx_clear = xtx::TruncateMatrixShares(xtx_raw, xtx::kFractionalBits);
    const xtx::Vector xty_clear = xtx::TruncateVectorShares(xty_raw, xtx::kFractionalBits);

    std::ofstream text((fs::path(out_dir) / "expected_cleartext.txt").string());
    xtx::Check(text.good(), "failed to open expected_cleartext.txt");
    text << std::fixed << std::setprecision(6);
    text << "Example plaintext X (decoded)\n";
    for (std::uint64_t r = 0; r < x_clear.shape.rows; ++r) {
      for (std::uint64_t c = 0; c < x_clear.shape.cols; ++c) {
        text << std::setw(10) << xtx::DecodeFixed(x_clear(r, c));
      }
      text << '\n';
    }
    text << "\nExample plaintext y (decoded)\n";
    for (std::uint64_t i = 0; i < y_clear.size; ++i) {
      text << std::setw(10) << xtx::DecodeFixed(y_clear(i)) << '\n';
    }
    text << "\nExpected X^T X (decoded)\n";
    for (std::uint64_t r = 0; r < xtx_clear.shape.rows; ++r) {
      for (std::uint64_t c = 0; c < xtx_clear.shape.cols; ++c) {
        text << std::setw(10) << xtx::DecodeFixed(xtx_clear(r, c));
      }
      text << '\n';
    }
    text << "\nExpected X^T y (decoded)\n";
    for (std::uint64_t i = 0; i < xty_clear.size; ++i) {
      text << std::setw(10) << xtx::DecodeFixed(xty_clear(i)) << '\n';
    }
    text << "\nExpected beta from numpy.linalg.solve(X^T X, X^T y)\n";
    text << "0.810979\n0.582994\n";

    std::cout << "Wrote example data to: " << out_dir << "\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "Error: " << e.what() << "\n";
    Usage(argv[0]);
    return 1;
  }
}
