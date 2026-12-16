// Table Lua « lab » : les expériences du Labo depuis un script (voir lab.hpp).
#pragma once

struct lua_State;
class Workspace;

// 'extendDeadline' : appelé après chaque expérience, dont la durée ne compte pas dans celle du script.
void openLabLibrary(lua_State* L, Workspace& ws, void (*extendDeadline)());
