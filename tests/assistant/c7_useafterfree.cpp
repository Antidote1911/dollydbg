// Défi 7 : utilisation après libération. closeSession libère la session, puis main s'en sert encore.
#include <cstdio>
#include <cstdlib>
#include <cstring>

struct Session {
    char* name;
    int id;
};

Session* openSession(const char* name, int id)
{
    Session* s = static_cast<Session*>(std::malloc(sizeof(Session)));
    s->name = strdup(name);
    s->id = id;
    return s;
}

void closeSession(Session* s)
{
    std::free(s->name);
    std::free(s);
}

void logSession(const Session* s) { std::printf("session %d : %zu caractères\n", s->id, std::strlen(s->name)); }

int main()
{
    Session* s = openSession("alice", 7);
    logSession(s);
    closeSession(s);
    logSession(s); // la session est déjà fermée
    return 0;
}
