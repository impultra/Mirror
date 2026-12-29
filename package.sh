#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
src=build/src.tgz
if [[ ! -f $src ]]; then
 curl -fsSL https://github.com/Genymobile/scrcpy/archive/refs/tags/v5.1.tar.gz -o "$src.part"
 mv "$src.part" "$src"
fi
echo "af919613f5676cd5310e5b0a4a9bbf58f8f34dd35ff34f00d3ba5f2d93958763  $src" | shasum -a 256 -c -
tar xzf "$src" -C build
python3 build_client.py
out=$(mktemp -d "$PWD/build/package.XXXXXX")
app="$out/Mirror.app"
c="$app/Contents"
h="$c/Helpers/Mirror.app"
mkdir -p "$c/MacOS" "$c/Resources" "$h/Contents/MacOS"
swiftc -module-cache-path "$PWD/build/cache" -O main.swift -o "$c/MacOS/Galaxy"
cp packaging/Info.plist "$c/"
cp packaging/Display.plist "$h/Contents/Info.plist"
cp packaging/{Galaxy.icns,Galaxy.svg,connect,scrcpy-LICENSE} main.swift discover.py "$c/Resources/"
cp build/scrcpy "$h/Contents/MacOS/"
audio=/opt/homebrew/opt/scrcpy/bin/scrcpy
"$audio" --version | grep '^scrcpy 5\.1 '
cp "$audio" "$h/Contents/MacOS/GalaxyAudio"
if [[ -s build/target ]]; then
 install -m 600 build/target "$c/Resources/target"
else
 echo '仅构建验证。连接前需提供 build/target 并重新构建。'
fi
codesign -f -s - "$h/Contents/MacOS/GalaxyAudio"
codesign -f -s - "$h"
codesign -f -s - "$app"
codesign --verify --deep "$app"
echo "$app"
