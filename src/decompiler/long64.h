// Inclus d'office dans les sources de Ghidra pour Windows, dont la copie reste ainsi non modifiée.
#pragma once
#ifdef __cplusplus
#include <cstdlib>
#include <io.h>
#include <string>
// « unsigned long » n'a que 32 bits sous Windows : stoul et strtoul y refuseraient ou tronqueraient les constantes et les
// adresses de 64 bits.
#define stoul stoull
#define strtoul strtoull
// slghscan.cc définit sa propre fonction isatty, que les en-têtes récents de MinGW déclarent déjà.
#define isatty ghidra_isatty
#endif
