// Inclus d'office dans les sources de Ghidra pour Windows, où « unsigned long » n'a que 32 bits : stoul et strtoul y
// refuseraient ou tronqueraient les constantes et les adresses de 64 bits. La copie de Ghidra reste ainsi non modifiée.
#pragma once
#ifdef __cplusplus
#include <cstdlib>
#include <string>
#define stoul stoull
#define strtoul strtoull
#endif
