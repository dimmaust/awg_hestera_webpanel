#!/usr/bin/env bash
# One-command entry point for a clean Ubuntu VPS. Git is not required.
set -Eeuo pipefail

readonly REPO="dimmaust/awg_hestera_webpanel"
readonly BRANCH="main"
readonly SOURCE_DIR="/root/awg-panel-src"

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Запустите установщик от root: sudo bash installer.sh"
[[ -r /etc/os-release ]] || die "Не удалось определить ОС"
. /etc/os-release
[[ ${ID:-} == ubuntu && ${VERSION_ID:-} =~ ^(22\.04|24\.04)$ ]] ||
  die "Поддерживается Ubuntu 22.04/24.04; обнаружено ${PRETTY_NAME:-${ID:-?}}"
[[ $(dpkg --print-architecture) == amd64 ]] || die "Поддерживается только amd64"

command -v curl >/dev/null || die "Не найден curl. Установите его: apt-get update && apt-get install -y curl"
command -v tar >/dev/null || die "Не найден tar"

work=$(mktemp -d /root/awg-panel-download.XXXXXX)
cleanup() { rm -rf "$work"; }
trap cleanup EXIT

archive="$work/source.tar.gz"
unpack="$work/source"
mkdir -p "$unpack"
url="https://codeload.github.com/${REPO}/tar.gz/refs/heads/${BRANCH}"
printf 'Загрузка AWG Console из GitHub (%s)...\n' "$BRANCH"
curl -fL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 -o "$archive" "$url"
tar -tzf "$archive" >/dev/null || die "Архив исходников повреждён"
tar -xzf "$archive" -C "$unpack" --strip-components=1
[[ -x "$unpack/bootstrap.sh" && -f "$unpack/install.sh" ]] || die "В архиве отсутствуют файлы установщика"

# Do not overwrite an arbitrary directory or an operator's manually maintained checkout.
if [[ -e "$SOURCE_DIR" && ! -f "$SOURCE_DIR/.awg-panel-managed-source" ]]; then
  die "$SOURCE_DIR уже существует и не принадлежит этому установщику. Используйте его bootstrap.sh вручную или сохраните каталог перед повторным запуском."
fi

if [[ -e "$SOURCE_DIR" ]]; then
  previous="${SOURCE_DIR}.previous-$(date +%Y%m%d-%H%M%S)"
  mv "$SOURCE_DIR" "$previous"
  printf 'Предыдущие исходники сохранены: %s\n' "$previous"
fi
mv "$unpack" "$SOURCE_DIR"
touch "$SOURCE_DIR/.awg-panel-managed-source"
printf 'AWG Console загружен в %s\n' "$SOURCE_DIR"
"$SOURCE_DIR/bootstrap.sh" "$@"
