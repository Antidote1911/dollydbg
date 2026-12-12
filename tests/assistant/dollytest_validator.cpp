// One submission, in a fresh process, using the same validation functions as the suite GUI.
#include "dollytest01_plain/logic.h"
#include "dollytest02_xor/logic.h"
#include "dollytest03_keygen/logic.h"
#include "dollytest04_antidebug/logic.h"
#include "dollytest05_beast/logic.h"
#include "dollytest06_tigress/check.h"
#include "dollytest07_maze/logic.h"

#include <iostream>
#include <string>

int main(int argc, char** argv)
{
    if (argc != 2) return 2;
    const std::string level = argv[1];
    std::string input;
    if (!std::getline(std::cin, input, '\0')) return 2;
    if (level == "dollytest01") return cm1::check(input) ? 0 : 1;
    if (level == "dollytest02") return cm2::check(input) ? 0 : 1;
    if (level == "dollytest03") {
        std::string serial;
        if (!std::getline(std::cin, serial, '\0')) return 2;
        return cm3::check(input, serial) ? 0 : 1;
    }
    // Both validators use this same cached environment check.
    if ((level == "dollytest04" || level == "dollytest05") && ad::token() != 0) return 3;
    if (level == "dollytest04") return cm4::check(input) ? 0 : 1;
    if (level == "dollytest05") {
        std::string flag;
        return beast::validate(input, flag) ? 0 : 1;
    }
    if (level == "dollytest06") {
        char flag[128]{};
        return cm6_check(input.c_str(), flag, sizeof(flag)) ? 0 : 1;
    }
    if (level == "dollytest07") return cm7::check(input) ? 0 : 1;
    return 2;
}
