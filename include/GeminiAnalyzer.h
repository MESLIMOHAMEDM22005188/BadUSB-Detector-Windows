#ifndef DESIGN_GEMINIANALYZER_H
#define DESIGN_GEMINIANALYZER_H

#include <string>

class GeminiAnalyzer {
public:
    explicit GeminiAnalyzer(const std::string& apiKey);

    void generateThreatReport(const std::string& log_filepath);

private:
    std::string api_key;
};

#endif //DESIGN_GEMINIANALYZER_H