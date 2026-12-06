#include "toolregistry.h"

namespace tools {
namespace {
QList<ToolInfo>& registry()
{
    static QList<ToolInfo> list;
    return list;
}
QStringList& rejected()
{
    static QStringList list;
    return list;
}
} // namespace

const QList<ToolInfo>& all() { return registry(); }
bool add(ToolInfo info)
{
    for (const ToolInfo& t : registry())
        if (t.id == info.id) {
            rejected().append(info.id);
            return false;
        }
    registry().append(std::move(info));
    return true;
}

QStringList conflicts() { return rejected(); }
void clearConflicts() { rejected().clear(); }
} // namespace tools
