#include "../include/KeystrokeCollector.h"
#include "../include/UsbUtils.h"

#include <windows.h>
#include <iostream>
#include <fstream>
#include <chrono>
#include <thread>
#include <map>

using namespace std;
using namespace std::chrono;
using Clock = steady_clock;
using TimePoint = time_point<Clock>;

namespace {

struct PendingKeyData {
    TimePoint start_time;
    long long flight_time_ms;
    long long inter_char_delay_ms;
};
constexpr int FLUSH_EVERY_N_KEYS = 20;

ofstream g_csvFile;
CollectionLabel g_label;
TimePoint g_last_key_down;
TimePoint g_last_key_up;
bool g_is_first_key = true;
int g_lines_since_last_flush = 0; 
HHOOK g_hook = nullptr;


map<DWORD, PendingKeyData> g_pending_keys;

void writeCsvHeaderIfNeeded() {
    if (g_csvFile.tellp() == 0) {
        g_csvFile << "character,flight_time_ms,inter_char_delay_ms,key_hold_time_ms,label\n";
    }
}

void resetSessionState() {
    g_last_key_down = TimePoint();
    g_last_key_up = TimePoint();
    g_is_first_key = true;
    g_lines_since_flush = 0;
    g_pending_keys.clear();
}

string vkCodeToSafeChar(DWORD vkCode) {
    switch (vkCode) {
        case VK_RETURN:    return "[ENTER]";
        case VK_TAB:       return "[TAB]";
        case VK_ESCAPE:    return "[ESC]";
        case VK_BACK:      return "[BACKSPACE]";
        case VK_SPACE:     return "[SPACE]";
        case VK_SHIFT:     return "[CTRL]";
        case VK_CONTROL:   return "[CTRL]";
        case VK_MENU:      return "[CTRL]";
        case VK_OEM_COMMA: return "[COMMA]";
        case VK_OEM_7:     return "[QUOTE]";
        case VK_OEM_5:     return "\\";
        case VK_OEM_2:     return "/";
        default: break;
    }

    BYTE keyboardState[256] = {0};
    GetKeyboardState(keyboardState);
    
    WCHAR buffer[4] = {0};

    int result = ToUnicode(vkCode, MapVirtualKey(vkCode, MAPVK_VK_TO_VSC), keyboardState, buffer, 4, 0);

    if (result > 0) {
        char narrow[8] = {0};
        int len = WideCharToMultiByte(CP_UTF8, 0, buffer, result, narrow, sizeof(narrow) - 1, nullptr, nullptr);
        if (len > 0) {
            return string(narrow, len);
        }
    }
    return "[UNICODE]";
}

LRESULT CALLBACK lowLevelKeyboardProc(int nCode, WPARAM wParam, LPARAM lParam) {
    if (nCode == HC_ACTION) {
        auto* kb = reinterpret_cast<KBDLLHOOKSTRUCT*>(lParam);
        DWORD vkCode = kb->vkCode;
        TimePoint t_now = Clock::now();

        if (wParam == WM_KEYDOWN || wParam == WM_SYSKEYDOWN) {

            if (g_pending_keys.find(vkCode) == g_pending_keys.end()) {
                long long flight_time = 0;
                long long inter_char_delay = 0;

                if (!g_is_first_key) {
                    flight_time = duration_cast<milliseconds>(t_now - g_last_key_up).count();
                    inter_char_delay = duration_cast<milliseconds>(t_now - g_last_key_down).count();
                }

                g_last_key_down = t_now;
                g_pending_keys[vkCode] = {t_now, flight_time, inter_char_delay};
            }
        }
        else if (wParam == WM_KEYUP || wParam == WM_SYSKEYUP) {
            g_last_key_up = t_now;

            auto it = g_pending_keys.find(vkCode);
            if (it != g_pending_keys.end()) {
                PendingKeyData data = it->second;
                long long hold_time_ms = duration_cast<milliseconds>(t_now - data.start_time).count();
                string safeChar = vkCodeToSafeChar(vkCode);

                if (g_is_first_key) {
                    g_is_first_key = false;
                }
                if (g_csvFile.is_open()) {
                    g_csvFile << safeChar << ","
                              << data.flight_time_ms << ","
                              << data.inter_char_delay_ms << ","
                              << hold_time_ms << ","
                              << static_cast<int>(g_label) << "\n";

                    if (++g_lines_since_flush >= FLUSH_EVERY_N_LINES) {
                        g_csvFile.flush();
                        g_lines_since_flush = 0;
                    }
                }
                cout << "[" << (g_label == CollectionLabel::Human ? "HUMAN" : "BADUSB") << "] "
                     << safeChar << " | flight=" << data.flight_time_ms
                     << "ms inter=" << data.inter_char_delay_ms
                     << "ms hold=" << hold_time_ms << "ms" << endl;

                g_pending_keys.erase(it);
            }
        }
    }
    return CallNextHookEx(g_hook, nCode, wParam, lParam);
}

void waitForNewUsbDevice() {
    int baseline = getUsbDeviceCount();
    cout << "[*] Baseline: " << baseline << " devices connected.\n";
    cout << "[*] Waiting for new USB device...\n";

    while (getUsbDeviceCount() <= baseline) {
        Sleep(100);
    }
    cout << "[*] New device detected! Starting capture...\n";
}

void runCountdown() {
    cout << "\n[*] PREPARING TO CAPTURE...\n";
    cout << "3...\n"; this_thread::sleep_for(seconds(1));
    cout << "2...\n"; this_thread::sleep_for(seconds(1));
    cout << "1...\n"; this_thread::sleep_for(seconds(1));
    cout << "[*] START! (Type naturally now)\n";
}
string getSafeChar(int charCode) {
    return string(1, static_cast<char>(charCode));
}

int startKeystrokeCollection(CollectionLabel label, const string& outputCsvPath, bool waitForNewUsb) {
    g_label = label;
    resetSessionState();

    cout << "--- KEYSTROKE COLLECTOR (" << (label == CollectionLabel::Human ? "HUMAN" : "BADUSB") << ") ---\n";
    cout << "[*] Saving to: " << outputCsvPath << "\n";

    if (waitForNewUsb) {
        waitForNewUsbDevice();
    } else {
        runCountdown();
    }
    g_csvFile.open(outputCsvPath, ios::out | ios::app);
    if (!g_csvFile.is_open()) {
        cerr << "[ERROR] Could not open output file: " << outputCsvPath << "\n";
        return 1;
    }
    writeCsvHeaderIfNeeded();

    g_hook = SetWindowsHookExW(WH_KEYBOARD_LL, lowLevelKeyboardProc, GetModuleHandleW(nullptr), 0);
    if (!g_hook) {
        cerr << "[ERROR] Failed to install keyboard hook! Try running as Administrator.\n";
        return 1;
    }

    cout << "[*] Capturing... (Ctrl+C to stop)\n";

     MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    UnhookWindowsHookEx(g_hook);
    g_csvFile.close();
    return 0;
}

