#!/usr/bin/env bash
# OpenVPN over TLS (stunnel) on 443 - auto installer/manager
# Purpose: make OpenVPN traffic look like ordinary HTTPS (legal privacy hardening)
# Tested: Debian/Ubuntu, RHEL/CentOS/Rocky/Alma
# License: MIT

set -o pipefail
umask 077

# --- basic checks ---
if readlink /proc/$$/exe | grep -q "dash"; then
  echo "Запустите этот скрипт через bash, а не sh"; exit 1
fi
if [[ "$EUID" -ne 0 ]]; then
  echo "Нужно запускать от root"; exit 1
fi
if [[ ! -e /dev/net/tun ]]; then
  echo "Отсутствует /dev/net/tun. Включите TUN перед запуском."; exit 1
fi

# --- CLI args ---
AUTO=0; FQDN=""; LE_EMAIL=""; FIRST_CLIENT="client"; NO_DNS_CHECK=0
ADD_CLIENT=""; REVOKE_CLIENT=""; RENEW=0; REMOVE_ALL=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --auto) AUTO=1; shift;;
    --fqdn) FQDN="$2"; shift 2;;
    --email) LE_EMAIL="$2"; shift 2;;
    --client) FIRST_CLIENT="$2"; shift 2;;
    --no-dns-check) NO_DNS_CHECK=1; shift;;
    --add-client) ADD_CLIENT="$2"; shift 2;;
    --revoke-client) REVOKE_CLIENT="$2"; shift 2;;
    --renew-cert) RENEW=1; shift;;
    --remove) REMOVE_ALL=1; shift;;
    -h|--help)
      cat <<USAGE
Usage:
  $0 --auto --fqdn FQDN --email EMAIL [--client NAME] [--no-dns-check]
  $0 --add-client NAME
  $0 --revoke-client NAME
  $0 --renew-cert
  $0 --remove
  (Без флагов) - интерактивное меню
USAGE
      exit 0;;
    *) echo "Неизвестный аргумент: $1"; exit 1;;
  esac
done

# --- OS detection ---
OS=""; GROUPNAME=""; RCLOCAL=""; PKG_MGR=""; UPDATE_CMD=""; STUNNEL_PKG=""; STUNNEL_SVC=""
CERTBOT_PKG="certbot"; EASYRSA_PKG="easy-rsa"

if [[ -e /etc/debian_version ]]; then
  OS="debian"; GROUPNAME="nogroup"; RCLOCAL="/etc/rc.local"
  PKG_MGR="apt-get -y install"; UPDATE_CMD="apt-get update -y"
  STUNNEL_PKG="stunnel4"; STUNNEL_SVC="stunnel4"
elif [[ -e /etc/redhat-release || -e /etc/centos-release || -e /etc/almalinux-release || -e /etc/rocky-release ]]; then
  OS="rhel"; GROUPNAME="nobody"; RCLOCAL="/etc/rc.d/rc.local"
  PKG_MGR="yum -y install"; UPDATE_CMD="yum -y update"
  STUNNEL_PKG="stunnel"; STUNNEL_SVC="stunnel"
else
  echo "Поддерживаются только Debian/Ubuntu и RHEL/CentOS/Rocky/Alma"; exit 1
fi

# --- globals ---
OVPN_DIR_BASE="/etc/openvpn"
OVPN_SERVER_DIR="$OVPN_DIR_BASE/server"   # Debian 10+
OVPN_CONF=""
VPN_NET="10.8.0.0/24"
VPN_SUBNET="10.8.0.0 255.255.255.0"
OVPN_LOCAL="127.0.0.1"
OVPN_PORT="1194"
OVPN_PROTO="tcp"
STUNNEL_PORT="443"
CLIENTS_DIR="/root"
BUNDLE_SUFFIX="-bundle.zip"

pa() { echo -e "\n>>> $*\n"; }
abort() { echo "Ошибка: $*" >&2; exit 1; }
detect_iface() { ip -4 route get 8.8.8.8 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1);exit}}'; }
detect_openvpn_layout() { [[ -d "$OVPN_SERVER_DIR" ]] && OVPN_CONF="$OVPN_SERVER_DIR/server.conf" || OVPN_CONF="$OVPN_DIR_BASE/server.conf"; }

print_quickstart_text() {
cat <<'EOS'
Как это использовать (коротко)

Подготовьте DNS: vpn.example.com должен указывать на ваш сервер (A‑запись).

Скачайте и запустите скрипт от root:

curl -O https://example.com/openvpn_tls443.sh   # или просто вставьте файл вручную
chmod +x openvpn_tls443.sh
sudo ./openvpn_tls443.sh

В установке укажите FQDN и e‑mail для Let’s Encrypt.

После установки выберите «Добавить клиента» — получите ZIP‑bundle в /root/IMYA-bundle.zip.

На клиенте запустите stunnel по конфигу из бандла, затем подключайтесь OpenVPN‑клиентом по IMYA.ovpn.
EOS
}

print_quickstart() {
  pa "Короткая инструкция (Quickstart)"
  print_quickstart_text
  print_quickstart_text > /root/QUICKSTART.txt
  echo "Также сохранено в /root/QUICKSTART.txt"
}

# --- simple DNS & IP checks (best-effort) ---
public_ip() {
  (curl -4 -s https://api.ipify.org || curl -4 -s https://ifconfig.co) 2>/dev/null
}
fqdn_resolves_to_me() {
  local tip; tip="$(public_ip)"; [[ -z "$tip" ]] && return 0
  local ips
  ips=$(getent ahosts "$FQDN" 2>/dev/null | awk '{print $1}' | sort -u)
  echo "$ips" | grep -q "$tip"
}

# --- firewall for LE 80/tcp ---
open_firewall_temp_80() {
  if command -v firewall-cmd >/dev/null 2>&1 && pgrep firewalld >/dev/null 2>&1; then
    firewall-cmd --zone=public --add-port=80/tcp || true
  else
    iptables -C INPUT -p tcp --dport 80 -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport 80 -j ACCEPT || true
  fi
}
close_firewall_temp_80() {
  if command -v firewall-cmd >/dev/null 2>&1 && pgrep firewalld >/dev/null 2>&1; then
    firewall-cmd --zone=public --remove-port=80/tcp || true
  fi
}

# --- packages ---
require_packages() {
  pa "Установка пакетов..."
  if [[ "$OS" = "debian" ]]; then
    $UPDATE_CMD || true
    $PKG_MGR openvpn "$EASYRSA_PKG" "$STUNNEL_PKG" iptables ca-certificates curl wget zip || abort "Установка пакетов не удалась"
    $PKG_MGR certbot || abort "Не удалось установить certbot"
    update-ca-certificates || true
    [[ -f /etc/default/stunnel4 ]] && sed -i 's/^ENABLED=.*/ENABLED=1/' /etc/default/stunnel4
  else
    $UPDATE_CMD || true
    yum -y install epel-release || true
    $PKG_MGR openvpn "$EASYRSA_PKG" "$STUNNEL_PKG" iptables ca-certificates curl wget zip || abort "Установка пакетов не удалась"
    $PKG_MGR "$CERTBOT_PKG" || abort "Не удалось установить certbot"
    update-ca-trust || true
    [[ ! -e "$RCLOCAL" ]] && { echo -e '#!/bin/sh -e\nexit 0' > "$RCLOCAL"; chmod +x "$RCLOCAL"; }
  fi
}

# --- Let's Encrypt ---
stop_web_stack_if_any() {
  systemctl stop nginx 2>/dev/null || true
  systemctl stop apache2 2>/dev/null || true
  systemctl stop httpd 2>/dev/null || true
}
start_web_stack_if_any() {
  systemctl start nginx 2>/dev/null || true
  systemctl start apache2 2>/dev/null || true
  systemctl start httpd 2>/dev/null || true
}

issue_lets_encrypt() {
  pa "Получение сертификата Let’s Encrypt для ${FQDN}..."
  [[ $NO_DNS_CHECK -eq 1 ]] || { fqdn_resolves_to_me || echo "Внимание: FQDN пока не указывает на этот сервер (попробую выдать сертификат всё равно)"; }
  open_firewall_temp_80
  systemctl stop "$STUNNEL_SVC" >/dev/null 2>&1 || true
  stop_web_stack_if_any
  certbot certonly --standalone -d "$FQDN" --email "$LE_EMAIL" --agree-tos --non-interactive --rsa-key-size 2048 || abort "Не удалось получить сертификат"
  start_web_stack_if_any
  mkdir -p /etc/letsencrypt/renewal-hooks/deploy
  cat > /etc/letsencrypt/renewal-hooks/deploy/reload-stunnel.sh <<EOF
#!/usr/bin/env bash
systemctl reload ${STUNNEL_SVC} 2>/dev/null || systemctl restart ${STUNNEL_SVC} 2>/dev/null || true
EOF
  chmod +x /etc/letsencrypt/renewal-hooks/deploy/reload-stunnel.sh
  close_firewall_temp_80
}

# --- Easy-RSA / PKI ---
setup_easy_rsa() {
  pa "Инициализация PKI (Easy‑RSA) и выпуск серверных ключей..."
  if [[ ! -d "$OVPN_DIR_BASE/easy-rsa" ]]; then
    if command -v make-cadir >/dev/null 2>&1; then
      make-cadir "$OVPN_DIR_BASE/easy-rsa"
    elif [[ -d /usr/share/easy-rsa ]]; then
      mkdir -p "$OVPN_DIR_BASE/easy-rsa"; cp -r /usr/share/easy-rsa/* "$OVPN_DIR_BASE/easy-rsa/"
    else
      abort "Не найден easy-rsa"
    fi
  fi
  cd "$OVPN_DIR_BASE/easy-rsa" || abort "Нет каталога easy-rsa"
  [[ -x ./easyrsa ]] || { [[ -x ./easyrsa.real ]] && ln -sf ./easyrsa.real ./easyrsa; }
  export EASYRSA_BATCH=1
  ./easyrsa init-pki
  ./easyrsa build-ca nopass
  ./easyrsa gen-req server nopass
  ./easyrsa sign-req server server
  ./easyrsa gen-dh
  EASYRSA_CRL_DAYS=3650 ./easyrsa gen-crl
  cp pki/ca.crt pki/dh.pem pki/issued/server.crt pki/private/server.key pki/crl.pem "$OVPN_DIR_BASE"/
  chown nobody:"$GROUPNAME" "$OVPN_DIR_BASE/crl.pem" 2>/dev/null || true
  openvpn --genkey --secret "$OVPN_DIR_BASE/ta.key"
}

# --- OpenVPN server ---
setup_openvpn_server() {
  pa "Настройка OpenVPN (loopback ${OVPN_LOCAL}:${OVPN_PORT}/${OVPN_PROTO})..."
  detect_openvpn_layout
  mkdir -p "$(dirname "$OVPN_CONF")"
  cat > "$OVPN_CONF" <<EOF
local ${OVPN_LOCAL}
port ${OVPN_PORT}
proto ${OVPN_PROTO}
dev tun
topology subnet
server ${VPN_SUBNET}
keepalive 10 120
persist-key
persist-tun
user nobody
group ${GROUPNAME}
status /var/log/openvpn-status.log
verb 3

ca ${OVPN_DIR_BASE}/ca.crt
cert ${OVPN_DIR_BASE}/server.crt
key ${OVPN_DIR_BASE}/server.key
dh ${OVPN_DIR_BASE}/dh.pem
tls-auth ${OVPN_DIR_BASE}/ta.key 0
crl-verify ${OVPN_DIR_BASE}/crl.pem

cipher AES-256-CBC
auth SHA256

push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 1.0.0.1"
EOF

  echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/30-openvpn-forward.conf
  sysctl -w net.ipv4.ip_forward=1 >/dev/null

  systemctl daemon-reload || true
  if systemctl list-unit-files | grep -q 'openvpn-server@'; then
    systemctl enable --now openvpn-server@server.service || abort "Не удалось запустить openvpn-server@server"
  else
    systemctl enable --now openvpn@server.service || abort "Не удалось запустить openvpn@server"
  fi
}

# --- stunnel server ---
setup_stunnel_server() {
  pa "Настройка stunnel на 443/tcp..."
  mkdir -p /etc/stunnel
  cat > /etc/stunnel/stunnel.conf <<EOF
# stunnel server for OpenVPN-over-TLS on 443
pid = /var/run/stunnel-openvpn.pid
foreground = no
output = /var/log/stunnel-openvpn.log
debug = info

[openvpn]
accept = ${STUNNEL_PORT}
connect = 127.0.0.1:${OVPN_PORT}
cert = /etc/letsencrypt/live/${FQDN}/fullchain.pem
key  = /etc/letsencrypt/live/${FQDN}/privkey.pem
options = NO_SSLv2
options = NO_SSLv3
options = NO_TLSv1
EOF
  [[ -f /etc/default/stunnel4 ]] && sed -i 's/^ENABLED=.*/ENABLED=1/' /etc/default/stunnel4
  systemctl enable --now "$STUNNEL_SVC" || abort "Не удалось запустить ${STUNNEL_SVC}"
}

# --- firewall & NAT ---
setup_firewall_nat() {
  pa "Настройка firewall и NAT..."
  IFACE=$(detect_iface)
  if command -v firewall-cmd >/dev/null 2>&1 && pgrep firewalld >/dev/null 2>&1; then
    firewall-cmd --zone=public --add-port=${STUNNEL_PORT}/tcp
    firewall-cmd --permanent --zone=public --add-port=${STUNNEL_PORT}/tcp
    firewall-cmd --zone=public --add-masquerade
    firewall-cmd --permanent --zone=public --add-masquerade
    firewall-cmd --direct --add-rule ipv4 nat POSTROUTING 0 -s ${VPN_NET} -o ${IFACE} -j MASQUERADE
    firewall-cmd --permanent --direct --add-rule ipv4 nat POSTROUTING 0 -s ${VPN_NET} -o ${IFACE} -j MASQUERADE
  else
    iptables -t nat -C POSTROUTING -s ${VPN_NET} -o ${IFACE} -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s ${VPN_NET} -o ${IFACE} -j MASQUERADE
    iptables -C INPUT -p tcp --dport ${STUNNEL_PORT} -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport ${STUNNEL_PORT} -j ACCEPT
    if [[ "$OS" = "debian" && ! -e "$RCLOCAL" ]]; then echo -e '#!/bin/sh -e\nexit 0' > "$RCLOCAL"; chmod +x "$RCLOCAL"; fi
    grep -q "MASQUERADE -s ${VPN_NET}" "$RCLOCAL" 2>/dev/null || sed -i "1 a\iptables -t nat -A POSTROUTING -s ${VPN_NET} -o ${IFACE} -j MASQUERADE" "$RCLOCAL"
    grep -q "dport ${STUNNEL_PORT}" "$RCLOCAL" 2>/dev/null || sed -i "1 a\iptables -I INPUT -p tcp --dport ${STUNNEL_PORT} -j ACCEPT" "$RCLOCAL"
  fi
}

# --- client template & bundle ---
client_common_template() {
cat > "$OVPN_DIR_BASE/client-common.txt" <<EOF
client
dev tun
proto ${OVPN_PROTO}
remote 127.0.0.1 ${OVPN_PORT}
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
auth SHA256
cipher AES-256-CBC
setenv opt block-outside-dns
key-direction 1
verb 3
EOF
}

newclient() {
  local CLIENT="$1"
  local OUT_OVPN="${CLIENTS_DIR}/${CLIENT}.ovpn"
  local OUT_STUNNEL="${CLIENTS_DIR}/${CLIENT}-stunnel.conf"
  local OUT_README="${CLIENTS_DIR}/README-${CLIENT}.txt"
  local OUT_ZIP="${CLIENTS_DIR}/${CLIENT}${BUNDLE_SUFFIX}"

  cp "$OVPN_DIR_BASE/client-common.txt" "$OUT_OVPN"
  {
    echo "<ca>";        cat "$OVPN_DIR_BASE/easy-rsa/pki/ca.crt"; echo "</ca>"
    echo "<cert>";      sed -ne '/BEGIN CERTIFICATE/,$ p' "$OVPN_DIR_BASE/easy-rsa/pki/issued/${CLIENT}.crt"; echo "</cert>"
    echo "<key>";       cat "$OVPN_DIR_BASE/easy-rsa/pki/private/${CLIENT}.key"; echo "</key>"
    echo "<tls-auth>";  sed -ne '/BEGIN OpenVPN Static key/,$ p' "$OVPN_DIR_BASE/ta.key"; echo "</tls-auth>"
  } >> "$OUT_OVPN"

  cat > "$OUT_STUNNEL" <<EOF
# stunnel client for OpenVPN-over-TLS
client = yes
fips = no
accept = 127.0.0.1:1194
connect = ${FQDN}:${STUNNEL_PORT}
sni = ${FQDN}
verifyChain = yes
CAfile = /etc/ssl/certs/ca-certificates.crt
options = NO_SSLv2
options = NO_SSLv3
options = NO_TLSv1
EOF

  cat > "$OUT_README" <<EOF
Как подключиться через stunnel + OpenVPN

1) Установите OpenVPN и stunnel:
   - Debian/Ubuntu: sudo apt-get install openvpn stunnel4
   - RHEL/CentOS/Rocky: sudo yum install openvpn stunnel
   - macOS: brew install openvpn stunnel
   - Windows: установите OpenVPN GUI и stunnel (https://www.stunnel.org/downloads.html)

2) Скопируйте файлы:
   - ${CLIENT}.ovpn
   - ${CLIENT}-stunnel.conf

3) Запустите stunnel:
   - Linux/macOS: sudo stunnel ${CLIENT}-stunnel.conf
   - Windows: импортируйте конфиг в stunnel GUI и запустите сервис.

4) Запустите OpenVPN:
   - Linux/macOS: sudo openvpn --config ${CLIENT}.ovpn
   - Windows: импортируйте ${CLIENT}.ovpn в OpenVPN GUI и подключитесь.
EOF

  (cd "$CLIENTS_DIR" && zip -q -j "$OUT_ZIP" "$OUT_OVPN" "$OUT_STUNNEL" "$OUT_README")
  echo "Клиент ${CLIENT} добавлен. Bundle: $OUT_ZIP"
}

add_client_flow() {
  local CLIENT="$1"
  cd "$OVPN_DIR_BASE/easy-rsa" || abort "Нет каталога easy-rsa"
  EASYRSA_BATCH=1 ./easyrsa build-client-full "$CLIENT" nopass
  client_common_template
  newclient "$CLIENT"
  print_quickstart
}

revoke_client_flow() {
  local CLIENT="$1"
  [[ -z "$CLIENT" ]] && abort "Укажите имя клиента для отзыва"
  cd "$OVPN_DIR_BASE/easy-rsa" || abort "Нет каталога easy-rsa"
  ./easyrsa --batch revoke "$CLIENT"
  EASYRSA_CRL_DAYS=3650 ./easyrsa gen-crl
  rm -f "pki/reqs/${CLIENT}.req" "pki/private/${CLIENT}.key" "pki/issued/${CLIENT}.crt"
  cp "pki/crl.pem" "$OVPN_DIR_BASE/crl.pem"
  chown nobody:"$GROUPNAME" "$OVPN_DIR_BASE/crl.pem" 2>/dev/null || true
  echo "Сертификат ${CLIENT} отозван."
}

renew_cert_flow() {
  [[ -z "$FQDN" ]] && FQDN="$(grep -oE 'live/([A-Za-z0-9\.\-]+)/fullchain\.pem' /etc/stunnel/stunnel.conf 2>/dev/null | sed 's#live/##; s#/fullchain.pem##' | head -1)"
  [[ -z "$FQDN" ]] && abort "Не удалось определить FQDN. Укажите через --fqdn"
  [[ -z "$LE_EMAIL" ]] && LE_EMAIL="admin@${FQDN#*.}"
  issue_lets_encrypt
  systemctl reload "$STUNNEL_SVC" || systemctl restart "$STUNNEL_SVC" || true
  echo "Сертификат обновлён."
}

remove_all_flow() {
  read -rp "Действительно удалить OpenVPN+stunnel и все настройки? [y/N]: " R
  [[ "$R" =~ ^[yY]$ ]] || { echo "Удаление отменено."; return; }
  systemctl stop "$STUNNEL_SVC" 2>/dev/null || true
  systemctl disable "$STUNNEL_SVC" 2>/dev/null || true
  systemctl stop openvpn@server 2>/dev/null || true
  systemctl stop openvpn-server@server 2>/dev/null || true

  if pgrep firewalld >/dev/null 2>&1; then
    firewall-cmd --zone=public --remove-port=${STUNNEL_PORT}/tcp || true
    firewall-cmd --permanent --zone=public --remove-port=${STUNNEL_PORT}/tcp || true
  else
    iptables -D INPUT -p tcp --dport ${STUNNEL_PORT} -j ACCEPT 2>/dev/null || true
  fi

  rm -rf /etc/stunnel /etc/letsencrypt/renewal-hooks/deploy/reload-stunnel.sh
  rm -rf "$OVPN_DIR_BASE"
  rm -f /etc/sysctl.d/30-openvpn-forward.conf
  sysctl -w net.ipv4.ip_forward=0 >/dev/null || true

  if [[ "$OS" = "debian" ]]; then
    apt-get -y remove --purge openvpn "$EASYRSA_PKG" "$STUNNEL_PKG" certbot || true
  else
    yum -y remove openvpn "$EASYRSA_PKG" "$STUNNEL_PKG" "$CERTBOT_PKG" || true
  fi
  echo "Удалено."
}

self_test() {
  pa "Проверка служб:"
  systemctl is-active --quiet "$STUNNEL_SVC" && echo "stunnel: active" || echo "stunnel: not active"
  systemctl is-active --quiet openvpn@server && echo "openvpn@server: active" || true
  systemctl is-active --quiet openvpn-server@server && echo "openvpn-server@server: active" || true
  ss -lntp 2>/dev/null | grep -E ":${STUNNEL_PORT}\s" && echo "Порт ${STUNNEL_PORT}/tcp слушается." || echo "Порт ${STUNNEL_PORT}/tcp не слушается."
}

# --- install ---
install_all() {
  [[ -z "$FQDN" || -z "$LE_EMAIL" ]] && abort "Для --auto нужны --fqdn и --email"
  require_packages
  detect_openvpn_layout
  issue_lets_encrypt
  setup_easy_rsa
  setup_openvpn_server
  setup_stunnel_server
  setup_firewall_nat
  client_common_template
  add_client_flow "$FIRST_CLIENT"
  self_test
  echo
  echo "Установка завершена. TLS‑домен: ${FQDN}"
  echo "Первый клиент: ${FIRST_CLIENT}"
  echo "Bundle: /root/${FIRST_CLIENT}${BUNDLE_SUFFIX}"
}

# --- menu ---
ask_params_menu() {
  echo "Укажите доменное имя (FQDN), на которое будет выдан TLS‑сертификат (A‑запись должна указывать на этот сервер)."
  read -rp "FQDN (например, vpn.example.com): " FQDN
  [[ -z "$FQDN" ]] && abort "FQDN обязателен"
  read -rp "E‑mail для Let’s Encrypt: " LE_EMAIL
  [[ -z "$LE_EMAIL" ]] && abort "E‑mail обязателен"
}

main_menu() {
  clear
  detect_openvpn_layout
  if [[ $AUTO -eq 1 ]]; then install_all; exit 0; fi
  if [[ -n "$ADD_CLIENT" ]]; then add_client_flow "$ADD_CLIENT"; exit 0; fi
  if [[ -n "$REVOKE_CLIENT" ]]; then revoke_client_flow "$REVOKE_CLIENT"; exit 0; fi
  if [[ $RENEW -eq 1 ]]; then renew_cert_flow; exit 0; fi
  if [[ $REMOVE_ALL -eq 1 ]]; then remove_all_flow; exit 0; fi

  echo "OpenVPN over TLS (stunnel) на 443 — установщик/менеджер"
  if [[ -f "$OVPN_CONF" || -f "$OVPN_DIR_BASE/server.conf" || -f "$OVPN_SERVER_DIR/server.conf" ]]; then
    echo
    echo "1) Добавить клиента"
    echo "2) Отозвать клиента"
    echo "3) Обновить TLS‑сертификат (Let’s Encrypt)"
    echo "4) Удалить OpenVPN+stunnel"
    echo "5) Показать короткую инструкцию"
    echo "6) Самотест (порты/сервисы)"
    echo "7) Выход"
    read -rp "Выбор [1-7]: " o
    case "$o" in
      1) read -rp "Имя клиента: " C; add_client_flow "$C";;
      2) read -rp "Имя клиента: " C; revoke_client_flow "$C";;
      3) renew_cert_flow;;
      4) remove_all_flow;;
      5) print_quickstart;;
      6) self_test;;
      7) exit 0;;
      *) echo "Неверный выбор";;
    esac
  else
    echo
    echo "1) Полная установка (интерактивно)"
    echo "2) Показать короткую инструкцию"
    echo "3) Выход"
    read -rp "Выбор [1-3]: " o
    case "$o" in
      1) ask_params_menu; install_all;;
      2) print_quickstart;;
      3) exit 0;;
      *) echo "Неверный выбор";;
    esac
  fi
}

main_menu
