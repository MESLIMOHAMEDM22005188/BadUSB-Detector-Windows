# BadUSB-Detector-Windows

A behavioral biometrics security agent that detects **BadUSB attacks** — malicious USB devices that impersonate a keyboard and inject commands at superhuman speed — by analyzing keystroke dynamics in real time and locking the system down the moment a non-human typing pattern is detected.

This is a **Windows port** of my original macOS BadUSB-Detector project. The detection logic and ML consensus engine are unchanged; the OS-level integration (keyboard hooking, USB enumeration, alerts, drive ejection) has been rewritten from Apple's frameworks to their native Windows equivalents.

---

## How it works

1. **Keystroke dynamics.** Every keypress is measured on three axes:
   - **Flight time** — delay between releasing one key and pressing the next
   - **Inter-character delay** — delay between two consecutive key-down events
   - **Hold time** — how long a key stays pressed

   Humans type with natural rhythm variance and micro-hesitations. A BadUSB payload injects keystrokes at near-perfect, machine-like intervals. This difference is the detection signal.

2. **ML consensus engine.** Five models are trained on labeled human vs. BadUSB typing data and vote independently on every keystroke:
   - XGBoost (primary decision model)
   - Random Forest
   - Support Vector Machine
   - Neural Network (custom bare-metal forward pass)
   - Logistic Regression

   Models are trained in Python (`scikit-learn` / `xgboost`), then the four non-XGBoost models are transpiled directly into C++ (`m2cgen`) for zero-dependency, high-speed native inference. XGBoost runs through its own C API against the exported `.json` model.

3. **Real-time lockdown.** A low-level keyboard hook watches a sliding window of the last 15 keystrokes. If XGBoost flags 3 or more of them above a 0.75 confidence threshold, the system:
   - Blocks all keyboard input at the OS level
   - Ejects any removable USB drives
   - Displays a threat alert with the full model consensus breakdown
   - Logs the payload for forensic review
   - Auto-unlocks after 10 seconds of input silence

4. **AI-generated threat reports.** After an attack is neutralized, the captured payload can optionally be sent to Google Gemini, which returns a plain-language forensic summary of what the payload was trying to do.

---

## Project structure

```
BadUSB-Detector-Windows/
├── CMakeLists.txt
├── include/
│   ├── UsbUtils.h              # USB device enumeration
│   ├── KeystrokeCollector.h    # Training data collection
│   ├── DisconnectKeyboard.h    # Real-time detection engine
│   ├── BadUSBDetector.h        # XGBoost inference wrapper
│   ├── GeminiAnalyzer.h        # Gemini API client
│   └── ShadowModels.h          # Auto-generated: RF/SVM/NN/LogReg as native C++
├── src/
│   ├── main.cpp
│   ├── UsbUtils.cpp             # SetupAPI-based USB enumeration
│   ├── KeystrokeCollector.cpp   # SetWindowsHookEx-based data collection
│   ├── DisconnectKeyboard.cpp   # Keyboard hook + lockdown + USB ejection
│   ├── BadUSBDetector.cpp       # XGBoost C API wrapper
│   ├── GeminiAnalyzer.cpp       # libcurl + nlohmann-json Gemini client
│   ├── shadow_evaluator.cpp     # Offline model comparison tool
│   ├── models_compare.py        # Trains all 5 models, exports XGBoost + .pkl files
│   ├── export_to_cpp.py         # Transpiles .pkl models into ShadowModels.h
│   └── visualize_live_metrics.py
├── data/                         # Collected training CSVs (gitignored)
├── shadow_models/                # Trained .pkl models (gitignored)
└── Threat_Reports/               # Generated Gemini reports (gitignored)
```

## macOS → Windows API mapping

| Function | macOS (original) | Windows (this port) |
|---|---|---|
| Keyboard capture / blocking | `CGEventTapCreate` | `SetWindowsHookExW(WH_KEYBOARD_LL, ...)` |
| USB device enumeration | `ioreg -p IOUSB \| grep -c "class"` | `SetupDiGetClassDevsW` (SetupAPI) |
| Alert dialogs | `osascript display alert` | `MessageBoxW` |
| Voice alert | `say -v Samantha` | SAPI (`ISpVoice::Speak`) |
| USB drive ejection | `diskutil eject /Volumes/*` | `DeviceIoControl` + `IOCTL_STORAGE_EJECT_MEDIA` |
| Open file / folder | `open <path>` | `ShellExecuteA` |
| User home / Desktop path | `getenv("HOME")` | `SHGetFolderPathA(CSIDL_DESKTOPDIRECTORY)` |

Everything else — the ML inference (`BadUSBDetector`, `ShadowModels.h`), the Gemini HTTP client logic, and the full Python training pipeline — is plain, portable C++/Python and required no changes.

---

## Requirements

- Windows 10/11
- Visual Studio 2022 Build Tools (MSVC compiler)
- [CMake](https://cmake.org/) ≥ 3.20
- [vcpkg](https://github.com/microsoft/vcpkg) for `curl` and `nlohmann-json`
- [XGBoost](https://github.com/dmlc/xgboost) built from source (no vcpkg port exists — see below)
- Administrator privileges at runtime (required for the low-level keyboard hook)

## Building

**1. Build XGBoost from source:**
```powershell
git clone --recursive https://github.com/dmlc/xgboost
cd xgboost
mkdir build && cd build
cmake .. -G "Visual Studio 17 2022" -A x64
cmake --build . --config Release
```

**2. Install curl and nlohmann-json via vcpkg:**
```powershell
git clone https://github.com/microsoft/vcpkg
.\vcpkg\bootstrap-vcpkg.bat
.\vcpkg\vcpkg.exe install curl nlohmann-json --triplet x64-windows
```

**3. Configure and build this project:**
```powershell
cmake -B build -S . -DCMAKE_TOOLCHAIN_FILE=<path-to-vcpkg>\scripts\buildsystems\vcpkg.cmake -G "Visual Studio 17 2022"
cmake --build build --config Release
```

**4. Place required runtime files next to the executable:**
- `badusb_xgboost.json` (trained model, produced by `models_compare.py`)
- `api_key.txt` (your Gemini API key — never commit this file)

## Usage

Run as Administrator:

```powershell
.\design.exe                    # real-time BadUSB detection (default)
.\design.exe --collect-human    # collect human typing samples for training
.\design.exe --collect-badusb   # collect BadUSB payload typing samples for training
.\design.exe --help
```

## Training the model

```powershell
python src/models_compare.py    # trains all 5 models, exports badusb_xgboost.json + .pkl files
python src/export_to_cpp.py     # transpiles .pkl models into include/ShadowModels.h
```

---

## Known limitations

- `BadUSBDetector.h/.cpp` were reconstructed from usage patterns elsewhere in the codebase rather than copied from an intact source file; the XGBoost C API call signatures should be double-checked against your training pipeline's expected input order (`flight, inter, hold`).
- Detection thresholds (`WINDOW_SIZE`, `THRESHOLD`, `SILENCE_TIMEOUT_SECONDS`) are hardcoded in `DisconnectKeyboard.cpp` rather than externally configurable.
- No mutex protection on state shared between the keyboard hook thread and the USB-monitoring thread.

## Security

An `api_key.txt` file containing a Google Gemini API key must be placed at the project root at runtime. **This file must never be committed** — see `.gitignore`.

## Credits

Original macOS implementation and concept by [your name]. Windows port developed with architectural guidance and API translation assistance.
