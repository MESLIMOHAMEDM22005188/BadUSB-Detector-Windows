#ifndef DESIGN_BADUSBDETECTOR_H
#define DESIGN_BADUSBDETECTOR_H

#include <string>
#include <xgboost/c_api.h>

// Enveloppe légère autour du modèle XGBoost exporté par models_compare.py
// (fichier "badusb_xgboost.json"). Utilise la XGBoost C API directement,
// cohérent avec le lien "xgboost" présent dans CMakeLists.txt.
class BadUSBDetector {
public:
    explicit BadUSBDetector(const std::string& modelPath);
    ~BadUSBDetector();

    // Retourne la probabilité (0.0 - 1.0) que cette frappe fasse partie
    // d'une injection BadUSB, à partir de ses 3 métriques de timing.
    // Ordre des features IDENTIQUE à l'entraînement Python :
    // flight_time_ms, inter_char_delay_ms, key_hold_time_ms.
    float predict(float flight, float inter, float hold);

private:
    BoosterHandle booster;
    bool modelLoaded;
};

#endif //DESIGN_BADUSBDETECTOR_H