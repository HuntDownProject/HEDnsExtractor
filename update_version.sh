#!/bin/bash
# update_version.sh
# Atualiza a linha da versão no utils/banner.go para refletir a versão do release

set -e

VERSION=$1
FILE="utils/banner.go"

if [[ -z "$VERSION" ]]; then
  echo "Uso: $0 <nova-versao>"
  exit 1
fi

# Atualiza a linha da versão
sed -i.bak -E "s/var version = \".*\"/var version = \"v$VERSION\"/" "$FILE"
rm -f "$FILE.bak"
