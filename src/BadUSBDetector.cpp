#include "../include/BadUSBDetector.h"
#include <iostream>

BadUSBDetector::BadUSBDetector(const std::string& modelPath) : booster(nullptr), modelLoaded(false) {
    if (XGBoosterCreate(nullptr, 0, &booster) != 0) {
        std::cerr << "[ERROR] Failed to create XGBoost booster.\n";
        return;
    }

    if (XGBoosterLoadModel(booster, modelPath.c_str()) != 0) {
        std::cerr << "[ERROR] Failed to load XGBoost model from: " << modelPath << "\n";
        std::cerr << "[XGBoost error] " << XGBGetLastError() << "\n";
        return;
    }

    modelLoaded = true;
    std::cout << "[INFO] XGBoost model loaded successfully from: " << modelPath << "\n";
}

BadUSBDetector::~BadUSBDetector() {
    if (booster) {
        XGBoosterFree(booster);
    }
}

float BadUSBDetector::predict(float flight, float inter, float hold) {
    if (!modelLoaded) {
        return 0.0f;
    }

    float features[3] = { flight, inter, hold };

    DMatrixHandle dmatrix;
    if (XGDMatrixCreateFromMat(features, 1, 3, -1.0f, &dmatrix) != 0) {
        std::cerr << "[ERROR] Failed to create DMatrix for prediction.\n";
        return 0.0f;
    }

    bst_ulong out_len = 0;
    const float* out_result = nullptr;

    // config = 0 -> defaults: pas de "training", pas de "iteration range" limitée.
    if (XGBoosterPredict(booster, dmatrix, 0, 0, 0, &out_len, &out_result) != 0) {
        std::cerr << "[ERROR] XGBoost prediction failed.\n";
        XGDMatrixFree(dmatrix);
        return 0.0f;
    }

    float probability = (out_len > 0) ? out_result[0] : 0.0f;

    XGDMatrixFree(dmatrix);
    return probability;
}