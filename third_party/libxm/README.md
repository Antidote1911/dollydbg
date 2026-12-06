# libxm

Lecteur de modules tracker (.xm, .mod, .s3m) de Romain « Artefact2 » Dal Maso,
<https://github.com/Artefact2/libxm>, révision `f39f47c` (2026-11-19). Licence WTFPL v2 (voir `COPYING`).

Utilisé par le stub de trainer pour la musique. Modifications locales :

- `xm.h` est généré depuis `xm.h.in` avec `XM_SAMPLE_TYPE = int16_t` ;
- `xm_internal.h` : repli sur `__builtin_popcountll` quand `<stdbit.h>` est absent (MinGW) ;
- `analyze.c` et les exemples ne sont pas inclus.

Les options de compilation sont définies dans le `CMakeLists.txt` racine (cible `cmxm`).
