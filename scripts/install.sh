#!/usr/bin/env bash
# Установка ServerSecurityGo на Ubuntu/Debian.
#
# Запуск прямо из GitHub:
#   curl -fsSL https://raw.githubusercontent.com/Zagorsky17/ServerSecurityGo/main/scripts/install.sh | sudo bash
# Конкретная версия:
#   curl -fsSL https://raw.githubusercontent.com/Zagorsky17/ServerSecurityGo/main/scripts/install.sh | sudo SSG_VERSION=v1.2.1 bash
#
# Что делает скрипт:
#   1. клонирует репозиторий в /opt/serversecuritygo (публичный, ключ не нужен);
#   2. собирает бинарник, если установлен Go 1.27.5+, иначе скачивает готовый
#      из GitHub Releases и проверяет SHA-256 и подпись через gh;
#   3. создаёт /opt/serversecuritygo/.env (права 600) из .env.example;
#   4. ставит необязательный systemd-юнит без включения и запуска службы;
#   5. создаёт ссылку /usr/local/bin/serversecuritygo для запуска
#      терминального интерфейса одной командой.
# Скрипт ничего не удаляет и не трогает другие проекты в /opt.
set -euo pipefail

APP_DIR="/opt/serversecuritygo"
REPO_URL="https://github.com/Zagorsky17/ServerSecurityGo.git"
REPO_SLUG="Zagorsky17/ServerSecurityGo"

die() { printf '\033[1;31mОшибка:\033[0m %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "запустите от root: curl ... | sudo bash"

# У v1.2.0 после ошибки проверки оставался клон с пустым bin.
# Возобновляем только чистый клон релиза без конфигурации и бинарника.
unfinished_install() {
  local changes file
  [[ -O "$APP_DIR" && ! -L "$APP_DIR" && -d "$APP_DIR/.git" && -O "$APP_DIR/.git" && ! -L "$APP_DIR/.git" &&
    -d "$APP_DIR/bin" && -O "$APP_DIR/bin" && ! -L "$APP_DIR/bin" ]] || return 1
  for file in .env allowlist.json bin/serversecuritygo; do
    [[ ! -e "$APP_DIR/$file" && ! -L "$APP_DIR/$file" ]] || return 1
  done
  [[ "$(git -C "$APP_DIR" remote get-url origin)" == "$REPO_URL" ]] || return 1
  git -C "$APP_DIR" describe --tags --exact-match --match 'v[0-9]*' HEAD >/dev/null 2>&1 || return 1
  changes="$(git -C "$APP_DIR" status --porcelain --ignored --untracked-files=all)" || return 1
  [[ -z "$changes" ]]
}

resume=false
if [ -e "$APP_DIR" ] || [ -L "$APP_DIR" ]; then
  if unfinished_install; then
    resume=true
  elif [ -f "$APP_DIR/bin/serversecuritygo" ]; then
    die "$APP_DIR уже существует. Для обновления: $APP_DIR/scripts/update.sh"
  else
    die "$APP_DIR уже существует. Чтобы сохранить данные, установка остановлена. Проверьте содержимое каталога."
  fi
fi

. /etc/os-release 2>/dev/null || true
case "${ID:-}" in
  ubuntu|debian) ;;
  *) printf '!! ОС %s не проверялась; поддерживаются Ubuntu и Debian. Продолжаю.\n' "${PRETTY_NAME:-неизвестна}" >&2 ;;
esac

# Нужны только git, curl и сертификаты; ставим, если их нет.
missing=()
for bin in git curl; do command -v "$bin" >/dev/null 2>&1 || missing+=("$bin"); done
if [ "${#missing[@]}" -gt 0 ]; then
  printf '==> Установка пакетов: %s ca-certificates\n' "${missing[*]}"
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing[@]}" ca-certificates
fi

# Версия: явная (SSG_VERSION), иначе последний релиз, иначе ветка main.
TAG="${SSG_VERSION:-}"
if [ -z "$TAG" ]; then
  TAG="$(curl -fsSL --max-time 20 "https://api.github.com/repos/${REPO_SLUG}/releases/latest" 2>/dev/null \
    | sed -nE 's/.*"tag_name": *"([^"]+)".*/\1/p' | sed -n '1p' || true)"
fi

if [ "$resume" = true ]; then
  [ -n "$TAG" ] || die "Не удалось определить последний релиз. Повторите команду или укажите SSG_VERSION."
  printf '==> Продолжаю прерванную установку в %s (%s)\n' "$APP_DIR" "$TAG"
  git -C "$APP_DIR" fetch -q origin "refs/tags/$TAG:refs/tags/$TAG"
  git -C "$APP_DIR" checkout -q --detach --no-overwrite-ignore "refs/tags/$TAG"
else
  printf '==> Клонирование %s в %s (%s)\n' "$REPO_URL" "$APP_DIR" "${TAG:-main}"
  git -c advice.detachedHead=false clone -q --branch "${TAG:-main}" "$REPO_URL" "$APP_DIR"
fi

cd "$APP_DIR"
# shellcheck source=lib.sh
. "$APP_DIR/scripts/lib.sh"
require_systemd

install -d -m 0755 "$APP_DIR/bin"
obtain_binary "$APP_DIR/bin/serversecuritygo.new" "$TAG"
mv -f "$APP_DIR/bin/serversecuritygo.new" "$APP_DIR/bin/serversecuritygo"

if [ ! -f "$APP_DIR/.env" ]; then
  install -m 0600 "$APP_DIR/.env.example" "$APP_DIR/.env"
  log "Создан $APP_DIR/.env (права 600) — по умолчанию панель только на 127.0.0.1:8090"
fi
chmod 600 "$APP_DIR/.env"

install_unit
install_link
write_self_baseline
log "Готово. Версия: $("$APP_DIR/bin/serversecuritygo" version)"

cat <<INFO

Диагностика по требованию: serversecuritygo
Полный обход:             serversecuritygo tui --full
Ctrl+C или q завершает локальную диагностику. Автозапуск не включён.

Для старой установки с работающей службой:
  systemctl disable --now serversecuritygo

Постоянный мониторинг — только по явному выбору:
  systemctl enable --now serversecuritygo
  serversecuritygo tui --socket /run/serversecuritygo/api.sock
Выход из клиента службы не останавливает саму службу.

Разовая проверка: $APP_DIR/bin/serversecuritygo scan --env-file $APP_DIR/.env
Снимок установки (полный обход): $APP_DIR/bin/serversecuritygo baseline save --env-file $APP_DIR/.env --name installation
Обновление: $APP_DIR/scripts/update.sh
Настройки:  $APP_DIR/.env
INFO
