#!/usr/bin/env bash
# Общие функции для install.sh, update.sh и rollback.sh.
# Подключается через source; сам по себе ничего не делает.

APP_NAME="serversecuritygo"
APP_DIR="/opt/serversecuritygo"
REPO_SLUG="Zagorsky17/ServerSecurityGo"
UNIT_PATH="/etc/systemd/system/${APP_NAME}.service"
# Ссылка для запуска командой serversecuritygo из любого каталога.
LINK_PATH="/usr/local/bin/${APP_NAME}"
BACKUP_DIR="/var/backups/${APP_NAME}"
DATA_DIR="/var/lib/${APP_NAME}"
# Минимальная версия Go для сборки из исходников (см. go.mod).
GO_MIN_VERSION=1.27.5

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mОшибка:\033[0m %s\n' "$*" >&2; exit 1; }

require_root() {
  [ "$(id -u)" -eq 0 ] || die "запустите от root (sudo -i или sudo bash ...)"
}

require_systemd() {
  if ! command -v systemctl >/dev/null 2>&1 || [ ! -d /run/systemd/system ]; then
    die "нужен systemd (Ubuntu/Debian)"
  fi
}

# detect_arch печатает архитектуру в терминах Go (amd64/arm64).
detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) die "архитектура $(uname -m) не поддерживается готовыми сборками; соберите из исходников (нужен Go ${GO_MIN_VERSION}+)" ;;
  esac
}

# latest_tag печатает тег последнего релиза или пустую строку.
latest_tag() {
  curl -fsSL --max-time 20 "https://api.github.com/repos/${REPO_SLUG}/releases/latest" 2>/dev/null \
    | sed -nE 's/.*"tag_name": *"([^"]+)".*/\1/p' | sed -n '1p' || true
}

# have_go проверяет, что установлен Go нужной версии.
have_go() {
  command -v go >/dev/null 2>&1 || return 1
  local v major minor patch min_major min_minor min_patch
  IFS=. read -r min_major min_minor min_patch <<< "$GO_MIN_VERSION"
  v="$(GOTOOLCHAIN=local go env GOVERSION 2>/dev/null)" || return 1
  [[ "$v" =~ ^go([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || return 1
  major="${BASH_REMATCH[1]}" minor="${BASH_REMATCH[2]}" patch="${BASH_REMATCH[3]}"
  (( major > min_major || (major == min_major && (minor > min_minor || (minor == min_minor && patch >= min_patch))) ))
}

# build_binary DEST VERSION — собрать из исходников текущего каталога.
build_binary() {
  local dest="$1" ver="$2"
  log "Сборка из исходников ($(go env GOVERSION))"
  CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${ver}" -o "$dest" ./cmd/serversecuritygo
}

# fetch_binary DEST TAG — проверить SHA-256 и происхождение до установки и запуска.
fetch_binary() {
  local dest="$1" tag="$2" arch tmp asset digest checksum
  digest="$(git rev-parse --verify HEAD)" || die "Не удалось определить коммит сборки"
  [[ "$digest" =~ ^[0-9a-f]{40}$ ]] || die "Некорректный идентификатор коммита"
  command -v gh >/dev/null 2>&1 || die "Для проверки подписи нужен GitHub CLI (gh attestation verify) или Go ${GO_MIN_VERSION}+ для сборки."
  arch="$(detect_arch)"
  asset="${APP_NAME}-linux-${arch}"
  tmp="$(mktemp -d)"
  log "Загрузка ${asset} (${tag}) с GitHub Releases"
  curl -fsSL --max-time 300 -o "${tmp}/${asset}" "https://github.com/${REPO_SLUG}/releases/download/${tag}/${asset}" \
    || { rm -rf "$tmp"; die "не удалось скачать ${asset} для ${tag}"; }
  curl -fsSL --max-time 60 -o "${tmp}/SHA256SUMS" "https://github.com/${REPO_SLUG}/releases/download/${tag}/SHA256SUMS" \
    || { rm -rf "$tmp"; die "не удалось скачать SHA256SUMS"; }
  checksum="$(sha256sum "$tmp/$asset")" || { rm -rf "$tmp"; die "Не удалось вычислить SHA-256"; }
  grep -Fxq "${checksum%% *}  $asset" "$tmp/SHA256SUMS" \
    || { rm -rf "$tmp"; die "контрольная сумма ${asset} не совпадает — файл повреждён или подменён"; }
  if ! curl -fsSL --max-time 60 -o "$tmp/provenance.json" "https://github.com/$REPO_SLUG/releases/download/$tag/provenance.json" ||
    ! gh attestation verify "$tmp/$asset" --bundle "$tmp/provenance.json" --repo "$REPO_SLUG" \
      --signer-workflow "$REPO_SLUG/.github/workflows/release.yml" --source-ref "refs/tags/$tag" \
      --source-digest "$digest" --deny-self-hosted-runners; then
    rm -rf "$tmp"
    die "Не удалось подтвердить происхождение $asset для $tag"
  fi
  install -m 0755 "${tmp}/${asset}" "$dest"
  rm -rf "$tmp"
}

# obtain_binary DEST TAG — собрать (если есть Go) или скачать бинарник.
# Для версии без релиза (ветка main) сборка обязательна.
obtain_binary() {
  local dest="$1" tag="$2"
  if have_go; then
    build_binary "$dest" "${tag:-$(git describe --tags --always 2>/dev/null || echo dev)}"
  elif [ -n "$tag" ]; then
    fetch_binary "$dest" "$tag"
  else
    die "релизов пока нет, а Go ${GO_MIN_VERSION}+ не установлен — собрать нечем"
  fi
  local reported
  reported="$("$dest" version)" || die "новый бинарник не запускается"
  [[ -z "$tag" || "$reported" == "$APP_NAME $tag ("* ]] || die "Версия программы не соответствует $tag"
}

# listen_addr печатает адрес панели из .env (по умолчанию 127.0.0.1:8090).
listen_addr() {
  local addr=""
  if [ -f "${APP_DIR}/.env" ]; then
    addr="$(grep -E '^SSG_LISTEN_ADDR=' "${APP_DIR}/.env" | tail -n1 | cut -d= -f2- | tr -d '"'"'" )"
  fi
  echo "${addr:-127.0.0.1:8090}"
}

# health_check ждёт ответа /healthz до 60 секунд. С выключенной панелью
# (SSG_LISTEN_ADDR=off) проверять нечего по HTTP: смотрим, что служба
# поднялась и держится, а не перезапускается по кругу.
health_check() {
  local addr port scheme="http" i
  addr="$(listen_addr)"
  if [ "$addr" = "off" ] || [ -z "$addr" ]; then
    for i in 1 2 3; do
      sleep 2
      systemctl is-active --quiet "$APP_NAME" || return 1
    done
    return 0
  fi
  port="${addr##*:}"
  if grep -qE '^SSG_TLS_CERT=.+' "${APP_DIR}/.env" 2>/dev/null; then scheme="https"; fi
  for i in $(seq 1 30); do
    if curl -fsSk --max-time 3 "${scheme}://127.0.0.1:${port}/healthz" >/dev/null 2>&1; then
      return 0
    fi
    if ! systemctl is-active --quiet "$APP_NAME" && [ "$i" -gt 3 ]; then
      return 1
    fi
    sleep 2
  done
  return 1
}

# Остановленная служба после обновления/отката остаётся остановленной.
restart_if_active() {
  if [ "$1" = true ]; then
    systemctl restart "$APP_NAME" && health_check
  fi
}

# backup_state сохраняет историю и настройки в /var/backups/serversecuritygo
# и оставляет 5 последних архивов.
backup_state() {
  install -d -m 0700 "$BACKUP_DIR"
  local f
  f="${BACKUP_DIR}/${APP_NAME}-$(date +%Y%m%d-%H%M%S).tar.gz"
  local items=()
  [ -d "$DATA_DIR" ] && items+=("$DATA_DIR")
  [ -f "${APP_DIR}/.env" ] && items+=("${APP_DIR}/.env")
  [ -f "${APP_DIR}/allowlist.json" ] && items+=("${APP_DIR}/allowlist.json")
  if [ "${#items[@]}" -gt 0 ]; then
    tar -czf "$f" "${items[@]}" 2>/dev/null && chmod 600 "$f" && log "Резервная копия: $f"
  fi
  # Имена архивов содержат дату, поэтому сортировка по имени = по времени.
  find "$BACKUP_DIR" -maxdepth 1 -name "${APP_NAME}-*.tar.gz" -printf '%f\n' | sort -r | tail -n +6 \
    | while read -r old; do rm -f -- "${BACKUP_DIR}/${old}"; done
}

# install_unit копирует systemd-юнит, если он изменился.
install_unit() {
  if ! cmp -s "${APP_DIR}/deploy/${APP_NAME}.service" "$UNIT_PATH" 2>/dev/null; then
    install -m 0644 "${APP_DIR}/deploy/${APP_NAME}.service" "$UNIT_PATH" || return 1
    systemctl daemon-reload || return 1
    log "systemd-юнит обновлён"
  fi
}

# install_link создаёт /usr/local/bin/serversecuritygo → бинарник в
# /opt/serversecuritygo, чтобы терминальный интерфейс открывался одной
# командой. Чужой файл с тем же именем не перезаписывается.
install_link() {
  if [ -e "$LINK_PATH" ] && [ ! -L "$LINK_PATH" ]; then
    warn "$LINK_PATH уже существует и это не ссылка — пропускаю; запускайте ${APP_DIR}/bin/${APP_NAME}"
    return 0
  fi
  ln -sfn "${APP_DIR}/bin/${APP_NAME}" "$LINK_PATH"
}

# remove_link удаляет ссылку, только если она указывает на наш бинарник.
remove_link() {
  if [ -L "$LINK_PATH" ] && [ "$(readlink "$LINK_PATH")" = "${APP_DIR}/bin/${APP_NAME}" ]; then
    rm -f "$LINK_PATH"
  fi
}

# Эталон записывает только установка/обновление; сама служба его не принимает.
# Каталоги совпадают с internal/selfcheck/files.go. Содержимое файлов не сохраняется.
write_self_baseline() (
  set -euo pipefail
  local base file sum size total=0 count=0 root="${1:-}"
  shopt -s nullglob dotglob
  [ ! -L "$DATA_DIR" ] || die "каталог данных не должен быть симлинком"
  install -d -m 0700 "$DATA_DIR" || return 1
  tmp="$(mktemp "$DATA_DIR/.self.sha256.XXXXXX")" || return 1
  trap 'rm -f -- "$tmp"' EXIT
  sum="$(sha256sum "$APP_DIR/bin/$APP_NAME")" || return 1
  printf '%s  binary\n' "${sum%% *}" > "$tmp" || return 1
  for base in /etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system /lib/systemd/system; do
    base="$root$base"
    for file in "$base/$APP_NAME.service" "$base/service.d/"*.conf "$base/$APP_NAME.service.d/"*.conf; do
      if [ ! -e "$file" ] && [ ! -L "$file" ]; then continue; fi
      [ -f "$file" ] || [ "$(readlink "$file" 2>/dev/null || true)" = /dev/null ] || die "необычный файл юнита: $file"
      case "$file" in *$'\n'*|*\\*) die "неподдерживаемое имя файла юнита" ;; esac
      count=$((count + 1))
      [ "$count" -le 1024 ] || die "слишком много файлов юнита"
      # Ограничение совпадает с ограничением чтения в Go.
      size="$(wc -c < "$file")" || return 1
      [ "$size" -le 1048576 ] || die "слишком большой файл юнита: $file"
      total=$((total + size))
      [ "$total" -le 8388608 ] || die "файлы юнита превышают общий лимит 8 МиБ"
      sum="$(sha256sum "$file")" || return 1
      printf '%s  %s\n' "${sum%% *}" "${file#"$root"}" >> "$tmp" || return 1
    done
  done
  [ -f "${root}/etc/systemd/system/$APP_NAME.service" ] || die "нет установленного юнита"
  chmod 600 "$tmp" || return 1
  mv -f -- "$tmp" "$DATA_DIR/self.sha256"
)

# Для отката возвращаем прежний эталон, не принимая текущее содержимое файлов.
save_self_baseline() {
  cp -p -- "$UNIT_PATH" "$APP_DIR/bin/.prev-unit" || return 1
  if [ -f "$DATA_DIR/self.sha256" ] && [ ! -L "$DATA_DIR/self.sha256" ]; then
    cp -p -- "$DATA_DIR/self.sha256" "$APP_DIR/bin/.prev-self.sha256"
  else
    rm -f -- "$APP_DIR/bin/.prev-self.sha256"
  fi
}

restore_self_baseline() {
  if [ -f "$APP_DIR/bin/.prev-unit" ]; then
    install -m 0644 "$APP_DIR/bin/.prev-unit" "$UNIT_PATH" || return 1
    systemctl daemon-reload || return 1
  else
    install_unit || return 1
  fi
  if [ -f "$APP_DIR/bin/.prev-self.sha256" ]; then
    install -m 0600 "$APP_DIR/bin/.prev-self.sha256" "$DATA_DIR/.self.sha256.restore" || return 1
    mv -f -- "$DATA_DIR/.self.sha256.restore" "$DATA_DIR/self.sha256"
  else
    rm -f -- "$DATA_DIR/self.sha256"
  fi
}
