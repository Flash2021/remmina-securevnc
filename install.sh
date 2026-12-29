#!/bin/bash
# Compila e instala o plugin e as traduções; não toca no remmina-plugin-vnc.so.
set -e
cd "$(dirname "$0")"
cmake -S . -B build && cmake --build build -j"$(nproc)"
sudo cmake --install build
echo "Done. Close Remmina completely (remmina -q) and open it again."
echo "Pronto. Feche o Remmina por completo (remmina -q) e abra de novo."
