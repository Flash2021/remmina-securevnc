#!/bin/bash
# Apaga só os arquivos deste projeto.
set -e
sudo rm -f "/usr/lib/$(gcc -print-multiarch)/remmina/plugins/remmina-plugin-securevnc.so" \
	/usr/share/locale/*/LC_MESSAGES/remmina-securevnc.mo
echo "Removed / Removido."
