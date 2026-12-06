// Utilisateur de la session graphique (différent de root quand le trainer est lancé avec sudo).
#pragma once
#ifndef _WIN32

#include <string>

struct SessionUser {
    unsigned uid = 0;
    unsigned gid = 0;
    std::string home;
};

SessionUser sessionUser();

#endif
