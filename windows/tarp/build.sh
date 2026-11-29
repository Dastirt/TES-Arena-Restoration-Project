#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
export TZ=UTC
umask 022

profile=${1:?Укажите профиль sdl или vulkan}
case "$profile" in
    sdl) disable_vulkan=ON ;;
    vulkan) disable_vulkan=OFF ;;
    *) printf 'Неизвестный профиль: %s\n' "$profile" >&2; exit 2 ;;
esac

if [[ ${MSYSTEM:-} != MINGW64 || $(gcc -dumpmachine) != x86_64-w64-mingw32 ]]; then
    printf '%s\n' 'Требуется MSYS2 MINGW64 и компилятор x86_64-w64-mingw32.' >&2
    exit 2
fi
root="build-tarp-$profile"
mkdir "$root"
mkdir "$root/evidence"
evidence="$root/evidence"
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD)
wild_commit=345a6dd94e89dda34072f1d03eb75180c9bc994f
jolt_commit=23dadd0e603f1b321142d4c74df07fce85064989

pacman -Q > "$evidence/packages.lock"
lock="windows/tarp/dependencies-$profile.lock"
if [[ -f "$lock" ]]; then
    diff -u --strip-trailing-cr "$lock" "$evidence/packages.lock"
fi
{
    printf 'Профиль %s\n' "$profile"
    printf 'OpenTESArena %s\n' "$(git rev-parse HEAD)"
    printf 'WildMIDI %s\n' "$wild_commit"
    printf 'Jolt Physics %s\n' "$jolt_commit"
    printf 'Образ %s %s\n' "${ImageOS:-не указан}" "${ImageVersion:-не указана}"
    printf 'SOURCE_DATE_EPOCH %s\n' "$SOURCE_DATE_EPOCH"
    gcc --version
    cmake --version
    python --version
} > "$evidence/build-info.txt"
cat "$evidence/build-info.txt" "$evidence/packages.lock"

git init -q "$root/wildmidi"
git -C "$root/wildmidi" fetch --depth=1 https://github.com/Mindwerks/wildmidi.git "$wild_commit"
git -C "$root/wildmidi" checkout --detach FETCH_HEAD
test "$(git -C "$root/wildmidi" rev-parse HEAD)" = "$wild_commit"
wild_prefix=$(cygpath -m "$root/wild-install")
build_path=$(cygpath -m "$PWD")
prefix_flags="\"-ffile-prefix-map=$build_path=.\""
cmake -S "$root/wildmidi" -B "$root/wild-build" -G 'MinGW Makefiles' \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$wild_prefix" \
    -DBUILD_SHARED_LIBS=ON -DWANT_PLAYER=OFF -DWANT_STATIC=OFF \
    "-DCMAKE_C_FLAGS=$prefix_flags" \
    -DCMAKE_SHARED_LINKER_FLAGS=-Wl,--no-insert-timestamp 2>&1 | tee "$evidence/wild-configure.log"
cmake --build "$root/wild-build" --parallel 2 2>&1 | tee "$evidence/wild-build.log"
cmake --install "$root/wild-build" 2>&1 | tee "$evidence/wild-install.log"
shopt -s nullglob
wild_imports=("$root/wild-install/lib/"*.dll.a)
wild_dlls=("$root/wild-install/bin/"*.dll)
if [[ ${#wild_imports[@]} != 1 || ${#wild_dlls[@]} != 1 ]]; then
    printf '%s\n' 'Установка WildMIDI должна содержать одну DLL и одну импортную библиотеку.' >&2
    exit 1
fi
wild_import=$(cygpath -m "${wild_imports[0]}")

cmake -S . -B "$root/engine" -G 'MinGW Makefiles' \
    -DCMAKE_BUILD_TYPE=ReleaseGeneric -DBUILD_SHARED_LIBS=OFF \
    "-DCMAKE_DISABLE_FIND_PACKAGE_Vulkan=$disable_vulkan" \
    "-DWILDMIDI_INCLUDE_DIR=$wild_prefix/include" "-DWILDMIDI_LIBRARY=$wild_import" \
    "-DCMAKE_C_FLAGS=$prefix_flags" "-DCMAKE_CXX_FLAGS=$prefix_flags" \
    -DCMAKE_EXE_LINKER_FLAGS=-Wl,--no-insert-timestamp \
    -DUSE_SSE4_1=OFF -DUSE_SSE4_2=OFF -DUSE_AVX=OFF -DUSE_AVX2=OFF \
    -DUSE_AVX512=OFF -DUSE_LZCNT=OFF -DUSE_TZCNT=OFF -DUSE_F16C=OFF -DUSE_FMADD=OFF \
    2>&1 | tee "$evidence/configure.log"
test "$(git -C "$root/engine/_deps/joltphysics-src" rev-parse HEAD)" = "$jolt_commit"
flags="$root/engine/OpenTESArena/CMakeFiles/otesa.dir/flags.make"
grep -Fq 'HAVE_WILDMIDI=1' "$flags"
if [[ "$profile" == vulkan ]]; then
    grep -Fq 'HAVE_VULKAN=1' "$flags"
elif grep -Fq 'HAVE_VULKAN=1' "$flags"; then
    printf '%s\n' 'Профиль SDL-only получил поддержку Vulkan.' >&2
    exit 1
fi
cache="$root/engine/CMakeCache.txt"
grep -Fxq 'CMAKE_BUILD_TYPE:STRING=ReleaseGeneric' "$cache"
grep -Fxq 'CMAKE_GENERATOR:INTERNAL=MinGW Makefiles' "$cache"
grep -Eq "^CMAKE_DISABLE_FIND_PACKAGE_Vulkan:[^=]+=$disable_vulkan$" "$cache"
grep -E '^CMAKE_BUILD_TYPE:|^CMAKE_GENERATOR:|^CMAKE_DISABLE_FIND_PACKAGE_Vulkan:|^Vulkan_(INCLUDE_DIR|LIBRARY):' \
    "$cache" | tee "$evidence/cmake-profile.txt"
cmake --build "$root/engine" --target otesa --parallel 2 2>&1 | tee "$evidence/build.log"
test -f "$root/engine/otesa.exe"
sha256sum "$root/engine/otesa.exe" | tee "$evidence/otesa.sha256"
ctest --test-dir "$root/engine" -N 2>&1 | tee "$evidence/ctest.log"
