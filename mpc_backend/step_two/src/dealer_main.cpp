#include <exception>
#include <iostream>
#include <string>

#include "common.h"
#include "io.h"

namespace {

void Usage(const char* argv0) {
  std::cerr << "Usage:\n"
            << "  " << argv0
            << " --x-rows <m> --x-cols <n> --out0 <triples_party0.bin> --out1 <triples_party1.bin>\n";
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
    std::uint64_t x_rows = 0;
    std::uint64_t x_cols = 0;
    std::string out0;
    std::string out1;

    for (int i = 1; i < argc; ++i) {
      const std::string arg = argv[i];
      if (arg == "--x-rows") {
        x_rows = std::stoull(NeedValue(i, argc, argv));
      } else if (arg == "--x-cols") {
        x_cols = std::stoull(NeedValue(i, argc, argv));
      } else if (arg == "--out0") {
        out0 = NeedValue(i, argc, argv);
      } else if (arg == "--out1") {
        out1 = NeedValue(i, argc, argv);
      } else if (arg == "--help" || arg == "-h") {
        Usage(argv[0]);
        return 0;
      } else {
        xtx::Fail("unknown argument: " + arg);
      }
    }

    xtx::Check(x_rows > 0, "--x-rows must be positive");
    xtx::Check(x_cols > 0, "--x-cols must be positive");
    xtx::Check(!out0.empty(), "--out0 is required");
    xtx::Check(!out1.empty(), "--out1 is required");

    const xtx::Matrix a_xt = xtx::RandomMatrix(x_cols, x_rows);
    const xtx::Matrix b_x = xtx::RandomMatrix(x_rows, x_cols);
    const xtx::Vector b_y = xtx::RandomVector(x_rows);

    const xtx::Matrix c_x = xtx::MatrixMulMod(a_xt, b_x);
    const xtx::Vector c_y = xtx::MatrixVectorMulMod(a_xt, b_y);

    auto [a0, a1] = xtx::RandomSharesForMatrix(a_xt);
    auto [bx0, bx1] = xtx::RandomSharesForMatrix(b_x);
    auto [cx0, cx1] = xtx::RandomSharesForMatrix(c_x);
    auto [by0, by1] = xtx::RandomSharesForVector(b_y);
    auto [cy0, cy1] = xtx::RandomSharesForVector(c_y);

    xtx::CorrelatedTripleShare t0;
    t0.x_rows = x_rows;
    t0.x_cols = x_cols;
    t0.a_xt = std::move(a0);
    t0.b_x = std::move(bx0);
    t0.c_x = std::move(cx0);
    t0.b_y = std::move(by0);
    t0.c_y = std::move(cy0);

    xtx::CorrelatedTripleShare t1;
    t1.x_rows = x_rows;
    t1.x_cols = x_cols;
    t1.a_xt = std::move(a1);
    t1.b_x = std::move(bx1);
    t1.c_x = std::move(cx1);
    t1.b_y = std::move(by1);
    t1.c_y = std::move(cy1);

    xtx::WriteTripleShareFile(out0, t0);
    xtx::WriteTripleShareFile(out1, t1);

    std::cout << "Wrote correlated Beaver triple shares:\n"
              << "  party 0: " << out0 << "\n"
              << "  party 1: " << out1 << "\n"
              << "for X with shape " << x_rows << " x " << x_cols << "\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "Error: " << e.what() << "\n";
    Usage(argv[0]);
    return 1;
  }
}
