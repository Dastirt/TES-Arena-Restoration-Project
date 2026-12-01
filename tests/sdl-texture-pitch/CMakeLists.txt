cmake_minimum_required(VERSION 3.21)
project(SdlTexturePitchTests LANGUAGES CXX)

find_path(SDL2_HEADERS SDL_render.h PATH_SUFFIXES SDL2 REQUIRED)

enable_testing()
add_executable(sdl-texture-pitch
    SdlTexturePitchTests.cpp
    ../../OpenTESArena/src/Rendering/SdlStreamingTexture.cpp)
target_compile_features(sdl-texture-pitch PRIVATE cxx_std_20)
target_include_directories(sdl-texture-pitch PRIVATE ../.. "${SDL2_HEADERS}")
# Use the SDL2 declarations with the test's own implementations.
target_compile_definitions(sdl-texture-pitch PRIVATE DECLSPEC=)
add_test(NAME sdl-texture-pitch COMMAND sdl-texture-pitch)
