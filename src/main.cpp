#include "DisconnectKeyboard.h"
#include "KeystrokeCollector.h"
#include <iostream>
#include <string>

using namespace std;

void printUsage(const char* progName) {
    cout << "Usage:\n"
         << "  " << progName << "                     -> lance la detection BadUSB (mode par defaut)\n"
         << "  " << progName << " --collect-human      -> collecte des donnees de frappe humaine\n"
         << "  " << progName << " --collect-badusb     -> collecte des donnees de frappe BadUSB\n";
}

int main(int argc, char* argv[]) {
    if (argc == 1) {
        return ejectBadUSB();
    }

    string arg = argv[1];

    if (arg == "--collect-human") {
        return startKeystrokeCollection(CollectionLabel::Human, "../data/human_data.csv", false);
    }
    if (arg == "--collect-badusb") {
        return startKeystrokeCollection(CollectionLabel::BadUSB, "../data/badusb_data.csv", true);
    }
    if (arg == "--help" || arg == "-h") {
        printUsage(argv[0]);
        return 0;
    }

    cerr << "[ERROR] Unknown argument: " << arg << "\n";
    printUsage(argv[0]);
    return 1;
}