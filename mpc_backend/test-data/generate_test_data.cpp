#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <cstdint> // Required for uint64_t
#include <map>
#include <cmath>
#include <algorithm>


struct Dataset {
    std::vector<std::vector<uint64_t>> X;
    std::vector<uint64_t> y;
    uint64_t rowCount = 0;
    uint64_t featureCount = 0;
};

// --- Gaussian Elimination Solver ---
// Solves the system A * beta = B
std::vector<double> solveLinearSystem(std::vector<std::vector<double>> A, std::vector<double> B) {
    int n = B.size();
    for (int i = 0; i < n; i++) {
        // Search for maximum in this column for pivoting
        double maxEl = std::abs(A[i][i]);
        int maxRow = i;
        for (int k = i + 1; k < n; k++) {
            if (std::abs(A[k][i]) > maxEl) {
                maxEl = std::abs(A[k][i]);
                maxRow = k;
            }
        }

        std::swap(A[maxRow], A[i]);
        std::swap(B[maxRow], B[i]);

        for (int k = i + 1; k < n; k++) {
            double c = -A[k][i] / A[i][i];
            for (int j = i; j < n; j++) {
                if (i == j) A[k][j] = 0;
                else A[k][j] += c * A[i][j];
            }
            B[k] += c * B[i];
        }
    }

    std::vector<double> beta(n);
    for (int i = n - 1; i >= 0; i--) {
        beta[i] = B[i] / A[i][i];
        for (int k = i - 1; k >= 0; k--) {
            B[k] -= A[k][i] * beta[i];
        }
    }
    return beta;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <path_to_csv_file>\n";
        return 1;
    }

    std::string Pathtofile = argv[1];
    std::ifstream file(Pathtofile);
    if (!file.is_open()) {
        std::cerr << "Error: Could not open file " << Pathtofile << "\n";
        return 1;
    }

    Dataset ds;
    std::string line;

    // 1. Skip Header Row
    std::getline(file, line);

    // 2. Parse CSV
    while (std::getline(file, line)) {
        if (line.empty()) continue;

        std::stringstream ss(line);
        std::string cell;
        std::vector<uint64_t> features;
        
        // Skip first column (Case Number)
        std::getline(ss, cell, ',');

        // Extract all remaining cells into a temporary vector of strings
        std::vector<std::string> tokens;
        while (std::getline(ss, cell, ',')) {
            tokens.push_back(cell);
        }

        if (tokens.size() < 2) continue; 

        // The last token is value for (category y)
        std::string yval = tokens.back();
        tokens.pop_back();
        if (yval == "Normal") {
          ds.y.push_back(1);
        }
        else if (yval == "Chemical_Diabetic") {
          ds.y.push_back(2);
        }
        else if (yval == "Overt_Diabetic") {
          ds.y.push_back(3);
        }

        // Everything else is a feature (X)
        std::vector<uint64_t> row_features;
        for (const auto& t : tokens) {
            try {
                row_features.push_back(std::stoull(t));
            } catch (...) {
                row_features.push_back(0); // Default for bad data
            }
        }
        ds.X.push_back(row_features);
    }
    
    ds.rowCount = ds.X.size();
    ds.featureCount = ds.rowCount > 0 ? ds.X[0].size() : 0;

    // --- 1. Compute Normal Equations: (X^T * X) * beta = X^T * y ---
    // We use doubles for math to avoid overflow and handle precision
    std::vector<std::vector<double>> XtX(ds.featureCount, std::vector<double>(ds.featureCount, 0.0));
    std::vector<double> Xty(ds.featureCount, 0.0);

    for (size_t i = 0; i < ds.rowCount; ++i) {
        for (size_t r = 0; r < ds.featureCount; ++r) {
            Xty[r] += (double)ds.X[i][r] * (double)ds.y[i];
            for (size_t c = 0; c < ds.featureCount; ++c) {
                XtX[r][c] += (double)ds.X[i][r] * (double)ds.X[i][c];
            }
        }
    }

    // --- 2. Solve for Beta ---
    std::vector<double> beta = solveLinearSystem(XtX, Xty);

    // --- 3. Output Beta Files ---
    // Binary
    std::ofstream bBin("beta-binary", std::ios::binary);
    bBin.write(reinterpret_cast<const char*>(&ds.featureCount), sizeof(uint64_t));
    for (double val : beta) {
        bBin.write(reinterpret_cast<const char*>(&val), sizeof(double));
    }
    bBin.close();

    // Text
    std::ofstream bText("beta-text");
    bText << ds.featureCount << "\n";
    for (double val : beta) {
        bText << val << "\n";
    }
    bText.close();

    /* Write to Binary */ 
    // --- WRITE X-data (Binary) ---
    std::ofstream xFile("X-data", std::ios::binary);
    // Row 1: m, Row 2: n
    xFile.write(reinterpret_cast<const char*>(&ds.rowCount), sizeof(uint64_t));
    xFile.write(reinterpret_cast<const char*>(&ds.featureCount), sizeof(uint64_t));
    
    // Feature values
    for (const auto& row : ds.X) {
        xFile.write(reinterpret_cast<const char*>(row.data()), ds.featureCount * sizeof(uint64_t));
    }
    xFile.close();

    // --- WRITE y-data (Binary) ---
    std::ofstream yFile("y-data", std::ios::binary);
    // Row 1: m
    yFile.write(reinterpret_cast<const char*>(&ds.rowCount), sizeof(uint64_t));
    
    // Category values (String Serialization)
    for (const auto& yval : ds.y) {
        // Write length so we know how many bytes to read back for this string
        yFile.write(reinterpret_cast<const char*>(&yval), sizeof(uint64_t));
    }
    yFile.close();

    /* Write to Human-readable Texts */
    std::ofstream xText("X-data-text");
    std::ofstream yText("y-data-text");

    // X-data-text format
    xText << ds.rowCount << "\n";
    xText << ds.featureCount << "\n";
    for (const auto& row : ds.X) {
        for (size_t i = 0; i < row.size(); ++i) {
            xText << row[i] << (i == row.size() - 1 ? "" : " ");
        }
        xText << "\n";
    }

    // y-data-text format
    yText << ds.rowCount << "\n";
    for (const auto& yval : ds.y) {
        yText << yval << "\n";
    }

    std::cout << "Successfully exported X-data, y-data, beta binaries.\n";
    return 0;
}