cmake_minimum_required(VERSION 3.18)
project(silane VERSION 0.1.0 LANGUAGES C)

if(NOT ANDROID OR NOT ANDROID_ABI STREQUAL "arm64-v8a")
    message(FATAL_ERROR "Use the Android NDK toolchain with ANDROID_ABI=arm64-v8a")
endif()

add_library(minecraft_stub SHARED src/minecraft_stub.c)
set_target_properties(minecraft_stub PROPERTIES
    OUTPUT_NAME minecraftpe
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/link-stubs"
)

add_library(silane SHARED src/silane.c src/discovery.c)
target_compile_features(silane PRIVATE c_std_11)
target_compile_options(silane PRIVATE -Wall -Wextra -Werror -fvisibility=hidden)
target_link_libraries(silane PRIVATE minecraft_stub log dl)
target_link_options(silane PRIVATE -Wl,--no-undefined)
set_target_properties(silane PROPERTIES SKIP_BUILD_RPATH TRUE)

install(TARGETS silane LIBRARY DESTINATION .)
