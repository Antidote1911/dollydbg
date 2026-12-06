#ifndef _WIN32
#include "sysuser.hpp"

#include <unistd.h>

#include <cstdlib>
#include <fstream>
#include <sstream>
#include <vector>

SessionUser sessionUser()
{
    SessionUser u;
    u.uid = ::getuid();
    u.gid = ::getgid();
    if (u.uid == 0) {
        // sudo / pkexec conservent l'identité d'origine dans l'environnement.
        const char* id = std::getenv("SUDO_UID");
        if (!id) id = std::getenv("PKEXEC_UID");
        if (id && *id) {
            u.uid = static_cast<unsigned>(std::strtoul(id, nullptr, 10));
            u.gid = u.uid;
            if (const char* g = std::getenv("SUDO_GID")) u.gid = static_cast<unsigned>(std::strtoul(g, nullptr, 10));
        }
    }
    // Lecture directe de /etc/passwd : getpwuid() n'est pas fiable dans un binaire statique.
    std::ifstream in("/etc/passwd");
    std::string line;
    while (std::getline(in, line)) {
        std::vector<std::string> f;
        std::stringstream ss(line);
        for (std::string part; std::getline(ss, part, ':');) f.push_back(part);
        if (f.size() >= 6 && std::strtoul(f[2].c_str(), nullptr, 10) == u.uid && !f[2].empty()) {
            u.home = f[5];
            break;
        }
    }
    if (u.home.empty() && u.uid == ::getuid())
        if (const char* h = std::getenv("HOME")) u.home = h;
    return u;
}
#endif
