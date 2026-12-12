#include "mazeroute.h"
#include "analysis.hpp"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStringList>
#include <algorithm>
#include <vector>

bool hasCornerMazeRules(const cm::ModuleAnalysis& analysis)
{
    for (const auto& str : analysis.strings) {
        const auto& text = str.text;
        if (text.find("coin haut gauche") != std::string::npos && text.find("coin bas droit") != std::string::npos &&
            text.find("U/R/D/L") != std::string::npos) return true;
    }
    return false;
}

QString mazeRoute(const cm::ModuleAnalysis& analysis)
{
    if (!hasCornerMazeRules(analysis)) return "error: no matching top-left to bottom-right U/R/D/L rules found";
    // Each row is a NUL-terminated ASCII string. Keep its file order, including repeated rows.
    QStringList grid, run;
    bool ambiguous = false;
    auto finishRun = [&] {
        if (run.size() >= 2 && run.size() <= 128) {
            if (grid.isEmpty()) grid = run;
            else if (grid != run) ambiguous = true;
        }
        run.clear();
    };
    uint64_t next = 0;
    for (const auto& str : analysis.strings) {
        const auto& row = str.text;
        const bool valid = !str.wide && row.size() >= 2 && row.size() <= 128 &&
                           row.find_first_not_of(".#") == std::string::npos;
        if (!run.isEmpty() && (!valid || str.address != next || size_t(run.front().size()) != row.size())) finishRun();
        if (valid) {
            if (run.size() <= 128) run << QString::fromStdString(row);
            next = str.address + row.size() + 1;
        }
    }
    finishRun();
    if (ambiguous) return "error: several distinct ASCII grids found";
    if (grid.isEmpty()) return "error: no rectangular ASCII maze found";
    const int width = int(grid.front().size()), height = int(grid.size());
    const int goal = width * height - 1;
    if (grid.front().front() == '#' || grid.back().back() == '#') return "error: start or exit is blocked";

    struct Move { int dx, dy; char letter; };
    static constexpr Move moves[] = {{0,-1,'U'}, {1,0,'R'}, {0,1,'D'}, {-1,0,'L'}};
    std::vector<int> parent(goal + 1, -1), queue{0};
    std::vector<char> direction(goal + 1);
    parent[0] = 0;
    for (size_t i = 0; i < queue.size() && parent[goal] == -1; ++i) {
        const int from = queue[i];
        for (auto move : moves) {
            const int x = from % width + move.dx, y = from / width + move.dy;
            if (x < 0 || x >= width || y < 0 || y >= height || grid[y][x] == '#') continue;
            const int to = y * width + x;
            if (parent[to] != -1) continue;
            parent[to] = from;
            direction[to] = move.letter;
            queue.push_back(to);
        }
    }
    if (parent[goal] == -1) return "error: no route from start to exit";
    QByteArray path;
    for (int at = goal; at != 0; at = parent[at]) path.append(direction[at]);
    std::reverse(path.begin(), path.end());
    const QJsonObject result{{"grid", QJsonArray::fromStringList(grid)}, {"moves", QString::fromLatin1(path)},
                             {"steps", int(path.size())}};
    return QString::fromUtf8(QJsonDocument(result).toJson(QJsonDocument::Compact));
}
