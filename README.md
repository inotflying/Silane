# Silane

Silane reduces CPU usage in Minecraft Bedrock on Apple Silicon with mcpelauncher.

- **Frame limiter** replaces busy waiting between frames with sleep when the game uses an explicit FPS cap.
- **NetherNet wait** fixes timed waits that can keep a CPU core busy even in the main menu.
- **LSE atomics** switches two atomic helpers to ARM LSE instructions. The benefit varies by workload.

Toggle each patch under **Mods → Silane**. Changes take effect after restarting Minecraft.

## Build

Install CMake and the Android NDK. Set `ANDROID_NDK_ROOT` to the NDK directory. The build uses a link-time stub for Minecraft.

From the Silane source directory, run:

```sh
cmake -S . -B build \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_ROOT/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-24 \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build
```
