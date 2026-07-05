cmake_minimum_required(VERSION 3.20)
project(design)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include_directories(include)

find_package(CURL REQUIRED)
find_package(nlohmann_json REQUIRED)
find_package(xgboost REQUIRED)

add_executable(design
        src/main.cpp
        include/KeystrokeCollector.h
        src/KeystrokeCollector.cpp
        include/DisconnectKeyboard.h
        src/DisconnectKeyboard.cpp
        include/UsbUtils.h
        src/UsbUtils.cpp
        include/BadUSBDetector.h
        src/BadUSBDetector.cpp
        include/GeminiAnalyzer.h
        src/GeminiAnalyzer.cpp
        src/shadow_evaluator.cpp
)

target_link_libraries(design
        PRIVATE
        CURL::libcurl
        nlohmann_json::nlohmann_json
        xgboost::xgboost
        user32.lib
        setupapi.lib
        sapi.lib
        shell32.lib
        kernel32.lib
)