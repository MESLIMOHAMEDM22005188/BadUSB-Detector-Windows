# BadUSB-Detector-Windows

Windows port of my original BadUSB-Detector project (originally built for macOS).

This version replaces the macOS-specific APIs (CGEventTap, ApplicationServices, Carbon, ioreg, osascript, diskutil) with their Windows equivalents (SetWindowsHookEx, SetupAPI, SAPI, DeviceIoControl) while keeping the same keystroke-dynamics detection logic and ML consensus engine (XGBoost, Random Forest, SVM, Neural Network, Logistic Regression).