#include "toolregistry.h"

namespace tools {
namespace {
QList<ToolInfo>& registry()
{
    static QList<ToolInfo> list;
    return list;
}
} // namespace

const QList<ToolInfo>& all() { return registry(); }
bool add(ToolInfo info)
{
    for (const ToolInfo& t : registry())
        if (t.id == info.id) return false;
    registry().append(std::move(info));
    return true;
}
} // namespace tools
