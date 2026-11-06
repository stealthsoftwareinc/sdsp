#pragma once

#include <cstdint>
#include <string>

#include "common.h"

namespace xtx {

Matrix ReadMatrixShareFile(const std::string& path);
Vector ReadVectorShareFile(const std::string& path);
void WriteMatrixShareFile(const std::string& path, const Matrix& matrix);
void WriteVectorShareFile(const std::string& path, const Vector& vector);

CorrelatedTripleShare ReadTripleShareFile(const std::string& path);
void WriteTripleShareFile(const std::string& path,
                          const CorrelatedTripleShare& triple);

void WriteOutputForStep3(const std::string& path, const Matrix& a_share,
                         const Vector& b_share);

}  // namespace xtx
