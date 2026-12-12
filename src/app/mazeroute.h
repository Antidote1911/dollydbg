#pragma once

#include <QString>

namespace cm { class ModuleAnalysis; }

bool hasCornerMazeRules(const cm::ModuleAnalysis& analysis);
QString mazeRoute(const cm::ModuleAnalysis& analysis);
