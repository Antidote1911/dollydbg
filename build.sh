#!/usr/bin/env bash
# Construction locale de DollyDbg.
set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
BUILD_DIR=${DOLLYDBG_BUILD_DIR:-"$ROOT_DIR/build"}
BUILD_TYPE=${CMAKE_BUILD_TYPE:-Release}
RUN_TESTS=0
SANITIZE=0
NO_PLUGINS=0

usage() {
    cat <<'EOF'
Usage: ./build.sh [options]

Options:
  --debug       Construire en mode Debug
  --test        Lancer CTest après la compilation
  --no-plugins  Compiler sans les greffons livrés ni les exemples
  --sanitize    Construire les tests moteur avec ASan et UBSan
  --clean       Utiliser build-clean comme dossier de compilation
  -h, --help    Afficher cette aide

Variables utiles:
  DOLLYDBG_BUILD_DIR       Dossier de compilation personnalisé
  CMAKE_BUILD_TYPE         Release ou Debug
EOF
}

while (($#)); do
    case "$1" in
        --debug) BUILD_TYPE=Debug ;;
        --test) RUN_TESTS=1 ;;
        --no-plugins) NO_PLUGINS=1 ;;
        --sanitize)
            SANITIZE=1
            BUILD_TYPE=Debug
            if [[ -z "${DOLLYDBG_BUILD_DIR+x}" ]]; then BUILD_DIR="$ROOT_DIR/build-sanitized"; fi
            ;;
        --clean) BUILD_DIR="$ROOT_DIR/build-clean" ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Option inconnue : $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

if command -v ninja >/dev/null 2>&1; then
    GENERATOR=Ninja
else
    GENERATOR="Unix Makefiles"
fi

echo "== Configuration ($BUILD_TYPE, $GENERATOR)"
CONFIGURE_ARGS=("-DCMAKE_BUILD_TYPE=$BUILD_TYPE")
BUILD_TARGETS=()
if ((NO_PLUGINS)); then
    CONFIGURE_ARGS+=(-DDOLLYDBG_BUILD_PLUGINS=OFF)
    if [[ -z "${DOLLYDBG_BUILD_DIR+x}" ]]; then BUILD_DIR="$BUILD_DIR-no-plugins"; fi
fi
if ((SANITIZE)); then
    CONFIGURE_ARGS+=(
        -DDOLLYDBG_BUILD_GUI=OFF
        -DDOLLYDBG_BUILD_TESTS=ON
        -DDOLLYDBG_ENGINE_TESTS_ONLY=ON
        -DDOLLYDBG_WINDOWS_STUB=OFF
        '-DCMAKE_C_FLAGS=-fsanitize=address,undefined -fno-omit-frame-pointer'
        '-DCMAKE_CXX_FLAGS=-fsanitize=address,undefined -fno-omit-frame-pointer'
        '-DCMAKE_EXE_LINKER_FLAGS=-fsanitize=address,undefined'
        '-DCMAKE_SHARED_LINKER_FLAGS=-fsanitize=address,undefined'
    )
    BUILD_TARGETS=(testgame core_test hex_test)
fi
cmake -S "$ROOT_DIR" -B "$BUILD_DIR" -G "$GENERATOR" "${CONFIGURE_ARGS[@]}"

echo "== Compilation"
if ((${#BUILD_TARGETS[@]})); then
    cmake --build "$BUILD_DIR" --parallel --target "${BUILD_TARGETS[@]}"
else
    cmake --build "$BUILD_DIR" --parallel
fi

if ((RUN_TESTS)); then
    echo "== Tests"
    ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=0:halt_on_error=1} \
        UBSAN_OPTIONS=${UBSAN_OPTIONS:-print_stacktrace=1:halt_on_error=1} \
        ctest --test-dir "$BUILD_DIR" --output-on-failure
fi

if ((SANITIZE)); then
    echo "Les tests sanitizers sont disponibles dans : $BUILD_DIR"
else
    echo "DollyDbg est disponible dans : $BUILD_DIR/dollydbg"
fi
