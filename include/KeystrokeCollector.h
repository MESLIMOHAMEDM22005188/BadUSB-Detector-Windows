#ifndef KEYSTROKE_COLLECTOR_H
#define KEYSTROKE_COLLECTOR_H

#include <string>

// Label attaché à chaque ligne du CSV, utilisé ensuite par le pipeline ML.
enum class CollectionLabel {
    Human = 0,
    BadUSB = 1
};

// Convertit un code de caractère brut en une représentation "safe" pour le CSV
// (gère les touches de contrôle, l'espace, les caractères étendus, etc.)
std::string getSafeChar(int charCode);

// Lance la collecte de données de frappe.
//
// label         : Human (0) ou BadUSB (1), écrit dans la colonne "label" du CSV.
// outputCsvPath : chemin du fichier CSV de sortie (créé avec un header s'il n'existe pas).
// waitForNewUsb : si true, attend qu'un nouveau device USB soit branché avant de démarrer
//                 la capture. Si false, démarre immédiatement après un compte à rebours.
int startKeystrokeCollection(CollectionLabel label,
                              const std::string& outputCsvPath,
                              bool waitForNewUsb);

#endif // KEYSTROKE_COLLECTOR_H