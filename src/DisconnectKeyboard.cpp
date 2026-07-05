#include "../include/DisconnectKeyboard.h"
#include "../include/UsbUtils.h"
#include "../include/BadUSBDetector.h"
#include "../include/GeminiAnalyzer.h"
#include "../include/ShadowModels.h"

#include <windows.h>
#include <sapi.h>
#include <iostream>
#include <thread>
#include <chrono>
#include <atomic>
#include <fstream>
#include <sstream>
#include <map>
#include <vector>
#include <iomanip>
#include <cstdio>
#include <filesystem>

#pragma comment(lib, "sapi.lib")

using namespace std;
using namespace std::chrono;

void runNativeModelEvaluation();

constexpr int WINDOW_SIZE = 15;
constexpr double THRESHOLD = 0.75;
constexpr int SILENCE_TIMEOUT_SECONDS = 10;

atomic<bool> INPUT_BLOCKED{false};
atomic<int> ATTACK_SEQUENCE_ID{0};
using Clock = steady_clock;

static HHOOK gHook = nullptr;

map<DWORD, Clock::time_point> key_press_starts;
bool first_key = true;
Clock::time_point last_key_release_time;
Clock::time_point t_last_threat_activity = Clock::now();

string pre_catch_payload;

struct KeyData {
    float flight;
    float inter;
    float hold;
};
vector<KeyData> window_buffer;

BadUSBDetector* ai_agent = nullptr;

string getCurrentTimestamp() {
    auto t = time(nullptr);
    tm tmBuf;
    localtime_s(&tmBuf, &t);
    ostringstream oss;
    oss << put_time(&tmBuf, "%Y-%m-%d %H:%M:%S");
    return oss.str();
}

// --- Popups / voix : équivalents Windows de osascript + say ---

void speak(const wstring& text) {
    ISpVoice* pVoice = nullptr;
    if (SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED))) {
        if (SUCCEEDED(CoCreateInstance(CLSID_SpVoice, nullptr, CLSCTX_ALL, IID_ISpVoice, (void**)&pVoice))) {
            pVoice->Speak(text.c_str(), SPF_ASYNC, nullptr);
            pVoice->Release();
        }
        CoUninitialize();
    }
}

void showPopup(const string& message) {
    thread([message]() {
        speak(L"Security Alert. Malicious USB Detected.");
        wstring wmsg(message.begin(), message.end());
        MessageBoxW(nullptr, wmsg.c_str(), L"THREAT ISOLATED", MB_OK | MB_ICONERROR | MB_TOPMOST);
    }).detach();
}

bool askYesNo(const wstring& title, const wstring& message) {
    int result = MessageBoxW(nullptr, message.c_str(), title.c_str(), MB_YESNO | MB_ICONQUESTION | MB_TOPMOST);
    return result == IDYES;
}

void showSecuredPopup() {
    thread([]() {
        MessageBoxW(nullptr,
            L"All malicious activity has been completely neutralized. Your input devices have been restored and you are safe to resume your work.",
            L"System Secured", MB_OK | MB_ICONINFORMATION | MB_TOPMOST);
    }).detach();
}

// --- Ejection USB : équivalent Windows de `diskutil eject` ---

void ejectAllRemovableDrives() {
    DWORD drives = GetLogicalDrives();
    for (char letter = 'A'; letter <= 'Z'; ++letter) {
        if (!(drives & (1 << (letter - 'A')))) continue;

        string rootPath = string(1, letter) + ":\\";
        if (GetDriveTypeA(rootPath.c_str()) != DRIVE_REMOVABLE) continue;

        string volumePath = "\\\\.\\" + string(1, letter) + ":";
        HANDLE hVolume = CreateFileA(volumePath.c_str(), GENERIC_READ | GENERIC_WRITE,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                      OPEN_EXISTING, 0, nullptr);
        if (hVolume == INVALID_HANDLE_VALUE) continue;

        DWORD bytesReturned;
        DeviceIoControl(hVolume, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &bytesReturned, nullptr);
        DeviceIoControl(hVolume, FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &bytesReturned, nullptr);
        DeviceIoControl(hVolume, IOCTL_STORAGE_EJECT_MEDIA, nullptr, 0, nullptr, 0, &bytesReturned, nullptr);

        CloseHandle(hVolume);
    }
}

void savePreCatchForensics() {
    if (pre_catch_payload.empty()) return;

    ofstream out("badusb_pre_catch.log", ios::app);
    if (out.is_open()) {
        out << "\n[" << getCurrentTimestamp() << "] ===== AI TRIGGERED =====\n";
        out << "Payload executed before detection:\n";
        out << pre_catch_payload << "\n";
        out << "========================================\n";
    }
    pre_catch_payload.clear();
}

double marginToProbability(double margin) {
    return 1.0 / (1.0 + exp(-margin));
}

void activateLockdown(float xgb_prob, double rf_prob, double svm_prob, double nn_prob, double log_prob) {
    if (!INPUT_BLOCKED.load()) {
        INPUT_BLOCKED.store(true);
        ATTACK_SEQUENCE_ID++;

        system("taskkill /F /IM python.exe /FI \"WINDOWTITLE eq visualize_live_metrics*\" >nul 2>&1");
        t_last_threat_activity = Clock::now();

        cout << "\n[!!!] XGBoost TRIGGERED LOCKDOWN [!!!]\n";
        savePreCatchForensics();

        thread(ejectAllRemovableDrives).detach();

        ofstream q("badusb_post_catch.log", ios::out | ios::app);
        if (q.is_open()) {
            q << "\n[" << getCurrentTimestamp() << "] ===== BLOCKED PAYLOAD =====\n";
        }

        stringstream ss;
        ss << "Input has been paralyzed!\n\n";
        ss << "LIVE AI JURY CONSENSUS (Threat Confidence):\n";
        ss << fixed << setprecision(1);
        ss << "- XGBoost (Active): " << (xgb_prob * 100.0) << "%\n";
        ss << "- Neural Network: " << (nn_prob * 100.0) << "%\n";
        ss << "- Random Forest: " << (rf_prob * 100.0) << "%\n";
        ss << "- Support Vector Machine: " << (svm_prob * 100.0) << "%\n";
        ss << "- Logistic Regression: " << (log_prob * 100.0) << "%\n\n";
        ss << "System will unlock after " << SILENCE_TIMEOUT_SECONDS << " seconds of silence.";

        showPopup(ss.str());
    }
}

void process_window() {
    if (window_buffer.size() < WINDOW_SIZE) return;

    int malicious_keystroke_count = 0;
    double last_rf_prob = 0, last_svm_prob = 0, last_nn_prob = 0, last_log_prob = 0;
    float last_xgb_prob = 0;

    for (const auto& k : window_buffer) {
        last_xgb_prob = ai_agent->predict(k.flight, k.inter, k.hold);

        double scaled_features[3];
        scale_features(k.flight, k.inter, k.hold, scaled_features);

        last_log_prob = marginToProbability(predict_logistic_reg(scaled_features));
        last_svm_prob = marginToProbability(predict_svm(scaled_features));

        double rf_output[2];
        predict_random_forest(scaled_features, rf_output);
        double total_trees = rf_output[0] + rf_output[1];
        last_rf_prob = (total_trees == 0) ? 0 : (rf_output[1] / total_trees);

        last_nn_prob = predict_neural_network(scaled_features);

        cout << "[CONSENSUS] XGB: " << (last_xgb_prob > THRESHOLD ? "BAD" : "SAFE ")
             << " | RF: " << (last_rf_prob > 0.5 ? "BAD" : "SAFE ")
             << " | SVM: " << (last_svm_prob > 0.5 ? "BAD" : "SAFE ")
             << " | NN: " << (last_nn_prob > 0.5 ? "BAD" : "SAFE ")
             << " | LogReg: " << (last_log_prob > 0.5 ? "BAD" : "SAFE ") << "\n";

        if (last_xgb_prob > THRESHOLD) {
            malicious_keystroke_count++;
        }
    }

    if (malicious_keystroke_count >= 3) {
        activateLockdown(last_xgb_prob, last_rf_prob, last_svm_prob, last_nn_prob, last_log_prob);
        window_buffer.clear();
    } else {
        window_buffer.erase(window_buffer.begin());
    }
}

// --- Hook clavier bas niveau : équivalent Windows de CGEventTap ---
// Retourner 1 (au lieu d'appeler CallNextHookEx) avale la frappe = clavier bloqué.

LRESULT CALLBACK lowLevelKeyboardProcDetect(int nCode, WPARAM wParam, LPARAM lParam) {
    if (nCode != HC_ACTION) {
        return CallNextHookEx(gHook, nCode, wParam, lParam);
    }

    auto* kb = reinterpret_cast<KBDLLHOOKSTRUCT*>(lParam);
    DWORD vkCode = kb->vkCode;
    bool is_blocked = INPUT_BLOCKED.load();
    auto now = Clock::now();

    if (is_blocked) {
        t_last_threat_activity = now;
    }

    if (wParam == WM_KEYDOWN || wParam == WM_SYSKEYDOWN) {
        BYTE keyboardState[256] = {0};
        GetKeyboardState(keyboardState);
        WCHAR buffer[4] = {0};
        int result = ToUnicode(vkCode, MapVirtualKey(vkCode, MAPVK_VK_TO_VSC), keyboardState, buffer, 4, 0);

        if (result > 0) {
            char c = static_cast<char>(buffer[0]);
            if (is_blocked) {
                ofstream q("badusb_post_catch.log", ios::out | ios::app);
                if (q.is_open()) {
                    if (c == 13 || c == 3) q << "\n";
                    else if (c >= 32 && c <= 126) q << c;
                }
            } else {
                if (c == 13 || c == 3) pre_catch_payload += '\n';
                else if (c >= 32 && c <= 126) pre_catch_payload += c;
            }
        }

        key_press_starts[vkCode] = now;
        return is_blocked ? 1 : CallNextHookEx(gHook, nCode, wParam, lParam);
    }
    else if (wParam == WM_KEYUP || wParam == WM_SYSKEYUP) {
        float hold = 0, flight = 0, inter = 0;

        auto it = key_press_starts.find(vkCode);
        if (it != key_press_starts.end()) {
            hold = static_cast<float>(duration_cast<milliseconds>(now - it->second).count());
            key_press_starts.erase(it);
        }

        if (!first_key) {
            inter = static_cast<float>(duration_cast<milliseconds>(now - last_key_release_time).count());
            flight = inter - hold;

            if (flight > 2000) {
                if (!is_blocked) {
                    window_buffer.clear();
                    pre_catch_payload.clear();
                }
            }
            else if (flight > 0 && hold > 0) {
                if (is_blocked) {
                    bool is_new = !filesystem::exists("catch_telemetry.csv");
                    ofstream telemetry("catch_telemetry.csv", ios::app);
                    if (telemetry.is_open()) {
                        if (is_new) telemetry << "flight,inter,hold,xgboost_prob\n";
                        float prob = ai_agent->predict(flight, inter, hold);
                        telemetry << flight << "," << inter << "," << hold << "," << prob << "\n";
                    }
                } else {
                    window_buffer.push_back({flight, inter, hold});
                    if (window_buffer.size() >= WINDOW_SIZE) process_window();
                }
            }
        }

        first_key = false;
        last_key_release_time = now;

        return is_blocked ? 1 : CallNextHookEx(gHook, nCode, wParam, lParam);
    }

    return CallNextHookEx(gHook, nCode, wParam, lParam);
}

string getApiKey() {
    ifstream file("api_key.txt");
    string key;
    if (file.is_open()) {
        getline(file, key);
        key.erase(remove(key.begin(), key.end(), '\n'), key.end());
        key.erase(remove(key.begin(), key.end(), '\r'), key.end());
    } else {
        cerr << "[ERROR] Could not find api_key.txt! Make sure it is in your root folder." << endl;
    }
    return key;
}

void clearOldForensicFiles() {
    remove("catch_telemetry.csv");
}

void monitorUsbLoop() {
    Sleep(2000);
    int baseline = getUsbDeviceCount();

    while (true) {
        Sleep(1000);

        if (INPUT_BLOCKED.load()) {
            auto quiet = duration_cast<seconds>(Clock::now() - t_last_threat_activity).count();

            if (quiet > SILENCE_TIMEOUT_SECONDS) {
                cout << "\n[INFO] Threat Neutralized. Restoring User Control.\n";

                speak(L"System secured.");
                savePreCatchForensics();

                INPUT_BLOCKED.store(false);
                window_buffer.clear();
                key_press_starts.clear();
                pre_catch_payload.clear();
                first_key = true;
                baseline = getUsbDeviceCount();

                int current_attack_id = ATTACK_SEQUENCE_ID.load();
                thread ui_recovery_thread([current_attack_id]() {

                    if (ATTACK_SEQUENCE_ID.load() != current_attack_id) return;
                    if (askYesNo(L"Threat Neutralized",
                                 L"The system has been unlocked. Would you like to view the attack description?")) {
                        if (ATTACK_SEQUENCE_ID.load() != current_attack_id) return;

                        cout << "[INFO] Consolidating forensic data for Gemini AI analysis...\n";

                        string combinedFile = "full_threat_analysis.log";
                        ofstream outfile(combinedFile);

                        ifstream pre("badusb_pre_catch.log");
                        if (pre.is_open()) {
                            outfile << "--- PRE-DETECTION SEQUENCE (TRIGGER) ---\n";
                            outfile << pre.rdbuf() << "\n\n";
                        }

                        ifstream post("badusb_post_catch.log");
                        if (post.is_open()) {
                            outfile << "--- POST-DETECTION SEQUENCE (ATTACKER INPUT WHILE LOCKED) ---\n";
                            outfile << post.rdbuf() << "\n";
                        }
                        outfile.close();

                        cout << "[INFO] Establishing secure connection to Gemini AI...\n";
                        string api_key = getApiKey();
                        GeminiAnalyzer ai_analyst(api_key);
                        ai_analyst.generateThreatReport(combinedFile);
                        remove(combinedFile.c_str());

                        cout << "[INFO] Gemini AI report completed!\n";
                    } else {
                        cout << "[INFO] Gemini Analysis declined by user.\n";
                    }

                    if (ATTACK_SEQUENCE_ID.load() != current_attack_id) return;
                    if (askYesNo(L"Threat Analysis Graphs",
                                 L"Would you like to generate and view the live telemetry graphs for this attack?")) {

                        if (ATTACK_SEQUENCE_ID.load() != current_attack_id) return;
                        cout << "[INFO] Generating Live Telemetry Graphs...\n";
                        int ret = system("python src\\visualize_live_metrics.py");

                        if (ATTACK_SEQUENCE_ID.load() != current_attack_id) return;
                        if (ret == 0) {
                            cout << "[INFO] Graphs generated successfully! Opening folder...\n";
                            system("start \"\" \"images\\live_attack_metrics\"");
                        } else {
                            cout << "[ERROR] Failed to generate graphs. Check Python path or script.\n";
                        }
                    } else {
                        cout << "[INFO] Telemetry Graphs declined by user.\n";
                    }

                    if (ATTACK_SEQUENCE_ID.load() != current_attack_id) return;
                    showSecuredPopup();
                    if (ATTACK_SEQUENCE_ID.load() == current_attack_id) {
                        clearOldForensicFiles();
                    }
                });
                ui_recovery_thread.detach();
            }
        } else {
            int current = getUsbDeviceCount();
            if (current != baseline) {
                baseline = current;
            }
        }
    }
}

int ejectBadUSB() {
    cout << "=======================================\n";
    cout << " XGBOOST BAD-USB DEFENSE INITIALIZING\n";
    cout << "=======================================\n";

    ai_agent = new BadUSBDetector("badusb_xgboost.json");

    gHook = SetWindowsHookExW(WH_KEYBOARD_LL, lowLevelKeyboardProcDetect, GetModuleHandleW(nullptr), 0);
    if (!gHook) {
        cerr << "FATAL: Failed to install keyboard hook! Try running as Administrator.\n";
        return 1;
    }

    thread usb(monitorUsbLoop);
    usb.detach();

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    UnhookWindowsHookEx(gHook);
    delete ai_agent;
    return 0;
}