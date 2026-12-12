#include "analysis.hpp"
#include "mazeroute.h"

#include <QJsonDocument>
#include <QJsonObject>
#include <cstdio>

int main()
{
    cm::ModuleAnalysis module;
    auto row = [&](uint64_t at, const std::string& text) {
        module.strings.push_back({at, text, false, static_cast<uint32_t>(text.size() + 1)});
    };
    row(10, "coin haut gauche; coin bas droit; U/R/D/L");
    row(100, "..#");
    row(104, "#..");
    auto result = [&] { return mazeRoute(module); };
    auto moves = [&] { return QJsonDocument::fromJson(result().toUtf8()).object().value("moves").toString(); };
    if (moves() != "RDR") return 1;
    row(200, "..#"); // identique dans un second segment
    row(204, "#..");
    if (moves() != "RDR") return 2;
    module.strings.back().text = "...";
    if (!result().contains("several distinct")) return 3;
    module.strings.resize(3);
    module.strings[1].text = ".##";
    if (!result().contains("no route")) return 4;
    module.strings[2].address++;
    if (!result().contains("no rectangular")) return 5;
    module.strings.erase(module.strings.begin());
    if (!result().contains("no matching")) return 6;
    std::puts("maze_route: route, duplicate, ambiguous, unreachable and missing grid/rules OK");
    return 0;
}
