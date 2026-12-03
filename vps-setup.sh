#!/usr/bin/env bash
# =====================================================================
#  vps-setup.sh —— 自用 VPS 一键搭建脚本
#  用途：新买的 VPS 登录后，一键搭好全套节点（全新生成密钥）
#    · Reality 443（VLESS + Vision，自有域名，回落本机 Nginx 伪装站）
#    · Hysteria2（锁定版本，salamander 混淆，校验哈希）
#    · BBR + fq、时间同步、防火墙、SSH 仅密钥登录（关闭 X11 转发）
#    · fail2ban 自动封禁 SSH 暴力破解 IP
#    · certbot 证书 + 自动续期（续期时临时开 80 端口）
#  不装任何面板，不向第三方服务器发送任何信息。
#  软件来源：系统官方软件源（nginx / certbot / chrony），
#            XTLS 官方安装脚本（Xray），apernet GitHub 发布页（Hysteria2）
#  支持系统：AlmaLinux / Rocky / CentOS Stream 9+，Debian 12+，Ubuntu 22.04+
# =====================================================================

set -o pipefail

CONF_FILE="${CONF_FILE:-/root/vpskit.conf}"
XRAY_CONF="${XRAY_CONF:-/usr/local/etc/xray/config.json}"
HY2_DIR="/etc/hysteria"
HY2_CONF="${HY2_CONF:-$HY2_DIR/config.yaml}"
HY2_BIN="${HY2_BIN:-/usr/local/bin/hysteria}"
AUTH_KEYS="${AUTH_KEYS:-/root/.ssh/authorized_keys}"
CERT_DIR="${CERT_DIR:-/etc/vpskit/cert}"
SITE_DIR="${SITE_DIR:-/usr/share/nginx/reality-site}"
NGINX_CONFD="${NGINX_CONFD:-/etc/nginx/conf.d}"
HOOK_DIR="${HOOK_DIR:-/etc/letsencrypt/renewal-hooks}"
LINK_FILE="${LINK_FILE:-/root/node-links.txt}"

REALITY_PORT=443
FALLBACK_PORT=8008
HY2_PORT=8443

# ---------- 输出 ----------
ok()   { echo -e "\033[32m[✓]\033[0m $*"; }
info() { echo -e "\033[36m[·]\033[0m $*"; }
warn() { echo -e "\033[33m[!]\033[0m $*"; }
die()  { echo -e "\033[31m[✗]\033[0m $*"; return 1; }
confirm() { local a; read -rp "$1 [y/N]: " a; [[ $a =~ ^[Yy]$ ]]; }

# ---------- 环境 ----------
need_root() { [[ $EUID -eq 0 ]] || { echo "请用 root 运行"; exit 1; }; }

detect_os() {
  [[ -r /etc/os-release ]] || { echo "无法识别系统"; exit 1; }
  # shellcheck disable=SC1091
  . /etc/os-release
  case " $ID $ID_LIKE " in
    *" rhel "*|*" centos "*|*" fedora "*|*" almalinux "*|*" rocky "*) FAMILY=rhel ;;
    *" debian "*|*" ubuntu "*) FAMILY=debian ;;
    *) echo "不支持的系统：$PRETTY_NAME"; exit 1 ;;
  esac
  OS_NAME="$PRETTY_NAME"
}

APT_UPDATED=0
pkg_install() {
  if [[ $FAMILY == rhel ]]; then
    dnf install -y "$@"
  else
    if [[ $APT_UPDATED -eq 0 ]]; then apt-get update -qq && APT_UPDATED=1; fi
    DEBIAN_FRONTEND=noninteractive apt-get install -y "$@"
  fi
}

get_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) echo unsupported ;;
  esac
}

server_ip() {
  ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}'
}

# ---------- 参数文件（首次运行自动生成，之后重跑沿用） ----------
CONF_VARS=(DOMAIN EMAIL UUID REALITY_PRIVATE_KEY REALITY_SHORT_ID
           HY2_PASSWORD HY2_OBFS_PASSWORD HY2_VERSION XRAY_VERSION SSH_PUBKEYS)

load_conf() {
  if [[ -f $CONF_FILE ]]; then
    # shellcheck disable=SC1090
    . "$CONF_FILE"
    ok "已读取参数文件：$CONF_FILE（沿用里面的域名和密钥）"
  else
    info "首次运行：域名等参数现场询问，密钥全部新生成，保存到 $CONF_FILE"
  fi
  HY2_VERSION="${HY2_VERSION:-v2.14.0}"
}

save_conf() {
  local v
  {
    echo "# vpskit.conf —— 本机节点参数（含密钥，请妥善保管）"
    echo "# 更新时间：$(date '+%F %T')"
    for v in "${CONF_VARS[@]}"; do printf '%s=%q\n' "$v" "${!v}"; done
  } > "$CONF_FILE"
  chmod 600 "$CONF_FILE"
}

ask_if_empty() {
  local var=$1 prompt=$2 val
  if [[ -z ${!var} ]]; then
    read -rp "$prompt: " val
    printf -v "$var" '%s' "$val"
  fi
}

# 邮箱只能是英文字符；输入法切换等混进的乱码会让证书申请失败，这里提前拦下并重问
valid_email() { local LC_ALL=C; [[ $1 =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]; }
ask_email() {
  ask_if_empty EMAIL "证书通知邮箱"
  while [[ -n $EMAIL ]] && ! valid_email "$EMAIL"; do
    warn "邮箱格式不对（可能混进了中文或看不见的字符），请切到英文输入法重新输入"
    read -rp "证书通知邮箱: " EMAIL
  done
}

check_dns() {
  local myip dnsip
  myip=$(server_ip)
  dnsip=$(getent ahostsv4 "$DOMAIN" | awk 'NR==1{print $1}')
  info "本机 IP：${myip:-未知}    $DOMAIN 解析到：${dnsip:-未解析}"
  if [[ -z $dnsip || $dnsip != "$myip" ]]; then
    warn "域名还没指向这台服务器。请先去 DNS 加一条 A 记录：${DOMAIN%%.*} → $myip，等几分钟生效"
    confirm "仍然继续？" || return 1
  else
    ok "域名已指向本机"
  fi
}

ask_pubkey() {
  [[ -s $AUTH_KEYS || -n $SSH_PUBKEYS ]] && return 0
  echo
  info "服务器上还没有你的 SSH 公钥。"
  echo "    Mac 终端运行：cat ~/.ssh/id_ed25519.pub （或 id_rsa.pub），把整行复制过来"
  echo "    Windows PowerShell 运行：Get-Content \$env:USERPROFILE\\.ssh\\id_ed25519.pub"
  echo "    （还没有密钥就先运行：ssh-keygen -t ed25519）"
  local k
  read -rp "粘贴公钥（直接回车跳过，将保留密码登录）: " k
  if [[ $k == ssh-* || $k == ecdsa-* ]]; then
    SSH_PUBKEYS="$k"; ok "已记下公钥"
  elif [[ -n $k ]]; then
    warn "这不像公钥（应以 ssh-ed25519 / ssh-rsa 开头），已跳过"
  fi
}

wizard() {
  echo
  echo "—— 开始前先确认几项 ——"
  ask_if_empty DOMAIN "节点域名（例如 us2.example.com）"
  ask_email
  [[ -n $DOMAIN && -n $EMAIL ]] || { die "域名和邮箱不能为空"; return 1; }
  check_dns || return 1
  ask_pubkey
  save_conf
  echo
  echo "  域名：$DOMAIN"
  echo "  邮箱：$EMAIL"
  echo "  将安装：Reality ${REALITY_PORT}/tcp + Hysteria2 ${HY2_VERSION}（${HY2_PORT}/udp）"
  if [[ -n $SSH_PUBKEYS || -s $AUTH_KEYS ]]; then
    echo "  SSH：有公钥，将改为仅密钥登录"
  else
    echo "  SSH：没有公钥，保留密码登录"
  fi
  echo
  confirm "确认开始？" || return 1
}

# ---------- 防火墙 ----------
fw_open() {   # fw_open 443/tcp
  if [[ $FAMILY == rhel ]]; then
    firewall-cmd --quiet --permanent --add-port="$1" && firewall-cmd --quiet --reload
  else
    ufw allow "$1" >/dev/null
  fi
}

# ---------- 1. 系统基础 ----------
step_base() {
  info "更新系统软件包……"
  if [[ $FAMILY == rhel ]]; then
    dnf -y upgrade
  else
    apt-get update -qq && APT_UPDATED=1 && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade
  fi

  info "安装基础工具……"
  if [[ $FAMILY == rhel ]]; then
    pkg_install curl tar openssl chrony firewalld || { die "基础工具安装失败"; return 1; }
  else
    pkg_install curl tar openssl chrony ufw iproute2 || { die "基础工具安装失败"; return 1; }
  fi

  info "开启 BBR + fq，调大 UDP 缓冲（Hysteria2 需要）……"
  cat > /etc/sysctl.d/99-vpskit.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
EOF
  sysctl --system >/dev/null
  if [[ $(sysctl -n net.ipv4.tcp_congestion_control) == bbr ]]; then ok "BBR 已开启"
  else warn "BBR 未生效（可能是 OpenVZ 机器），不影响节点使用"; fi

  info "时间同步……"
  if [[ $FAMILY == rhel ]]; then systemctl enable --now chronyd >/dev/null 2>&1
  else systemctl enable --now chrony >/dev/null 2>&1; fi
  timedatectl set-ntp true 2>/dev/null
  ok "时间同步已开启"

  info "配置防火墙（只开 SSH 和 ${REALITY_PORT}/tcp）……"
  if [[ $FAMILY == rhel ]]; then
    systemctl enable --now firewalld >/dev/null 2>&1
    firewall-cmd --quiet --permanent --add-service=ssh
    firewall-cmd --quiet --permanent --add-port=${REALITY_PORT}/tcp
    firewall-cmd --quiet --reload
  else
    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null
    ufw allow 22/tcp >/dev/null
    ufw allow ${REALITY_PORT}/tcp >/dev/null
    ufw --force enable >/dev/null
  fi
  ok "防火墙已开启"

  step_ssh
  step_fail2ban
}

step_ssh() {
  info "配置 SSH 仅密钥登录……"
  mkdir -p "$(dirname "$AUTH_KEYS")" && chmod 700 "$(dirname "$AUTH_KEYS")"
  touch "$AUTH_KEYS" && chmod 600 "$AUTH_KEYS"
  ask_pubkey
  if [[ -n $SSH_PUBKEYS ]]; then
    local k added=0
    while IFS= read -r k; do
      [[ -z $k || $k == \#* ]] && continue
      grep -qxF "$k" "$AUTH_KEYS" || { echo "$k" >> "$AUTH_KEYS"; added=$((added+1)); }
    done <<< "$SSH_PUBKEYS"
    ok "写入公钥 $added 把（已有的不重复写）"
    save_conf
  fi

  if [[ ! -s $AUTH_KEYS ]]; then
    warn "服务器上没有任何 SSH 公钥，为防止把自己锁在外面，暂不关闭密码登录"
    return 0
  fi

  if ! grep -qE '^\s*Include\s+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config; then
    sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
  fi
  mkdir -p /etc/ssh/sshd_config.d
  cat > /etc/ssh/sshd_config.d/00-vpskit.conf <<'EOF'
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
X11Forwarding no
EOF
  if sshd -t 2>/dev/null; then
    systemctl restart sshd 2>/dev/null || systemctl restart ssh
    ok "SSH 已改为仅密钥登录"
    warn "先别关当前窗口！另开一个终端用密钥登录试一下，能登进去再关"
  else
    rm -f /etc/ssh/sshd_config.d/00-vpskit.conf
    warn "SSH 配置检查没通过，已撤回，密码登录保持不变"
  fi
}

# fail2ban：10 分钟内失败 5 次封 1 小时，屡犯递增，最长 1 周。装不上只警告，不影响后续步骤
step_fail2ban() {
  info "安装 fail2ban（自动封禁 SSH 暴力破解）……"
  if [[ $FAMILY == rhel ]]; then
    { pkg_install epel-release && pkg_install fail2ban-server fail2ban-firewalld fail2ban-systemd; } \
      || { warn "fail2ban 安装失败，跳过（密钥登录本身已经足够安全）"; return 0; }
  else
    pkg_install fail2ban python3-systemd \
      || { warn "fail2ban 安装失败，跳过（密钥登录本身已经足够安全）"; return 0; }
  fi
  local banaction=""
  [[ $FAMILY == debian ]] && banaction="banaction = ufw"   # RHEL 由 fail2ban-firewalld 自带的配置接到 firewalld
  cat > /etc/fail2ban/jail.local <<EOF
[DEFAULT]
backend = systemd
${banaction}
bantime = 1h
bantime.increment = true
bantime.maxtime = 1w
findtime = 10m
maxretry = 5

[sshd]
enabled = true
port = ssh
EOF
  systemctl enable fail2ban >/dev/null 2>&1
  systemctl restart fail2ban
  sleep 2
  if systemctl is-active --quiet fail2ban && fail2ban-client status sshd >/dev/null 2>&1; then
    ok "fail2ban 已开启（密钥登录不算失败，不会封到自己）"
  else
    warn "fail2ban 没能正常启动，可稍后查看：journalctl -u fail2ban -n 30"
  fi
}

# ---------- 2. 证书 ----------
write_cert_hooks() {
  mkdir -p "$HOOK_DIR/pre" "$HOOK_DIR/post" "$HOOK_DIR/deploy"
  local open80 close80
  if [[ $FAMILY == rhel ]]; then
    open80='firewall-cmd --quiet --add-port=80/tcp || true'
    close80='firewall-cmd --quiet --remove-port=80/tcp || true'
  else
    open80='ufw allow 80/tcp >/dev/null || true'
    close80='ufw delete allow 80/tcp >/dev/null || true'
  fi

  cat > "$HOOK_DIR/pre/vpskit.sh" <<EOF
#!/bin/sh
# 续期前：停 nginx 腾出 80 端口，临时开放 80
systemctl stop nginx 2>/dev/null || true
$open80
EOF
  cat > "$HOOK_DIR/post/vpskit.sh" <<EOF
#!/bin/sh
# 续期后：关 80，启动 nginx
$close80
systemctl is-enabled --quiet nginx 2>/dev/null && systemctl start nginx || true
EOF
  cat > "$HOOK_DIR/deploy/vpskit.sh" <<EOF
#!/bin/sh
# 新证书拿到后：复制到 $CERT_DIR，重载 nginx、重启 hysteria
set -e
D=$CERT_DIR
mkdir -p \$D
install -m 644 "\$RENEWED_LINEAGE/fullchain.pem" \$D/fullchain.crt
G=root; getent group hysteria >/dev/null && G=hysteria
install -m 640 -g \$G "\$RENEWED_LINEAGE/privkey.pem" \$D/private.key
command -v selinuxenabled >/dev/null && selinuxenabled && chcon -R -t cert_t \$D || true
systemctl is-active --quiet nginx && systemctl reload nginx || true
systemctl is-active --quiet hysteria-server && systemctl restart hysteria-server || true
EOF
  chmod 755 "$HOOK_DIR"/{pre,post,deploy}/vpskit.sh
}

step_cert() {
  ask_if_empty DOMAIN "节点域名（例如 us2.example.com）"
  ask_email
  [[ -n $DOMAIN && -n $EMAIL ]] || { die "域名和邮箱不能为空"; return 1; }
  save_conf
  check_dns || return 1

  info "安装 certbot（系统官方源）……"
  if [[ $FAMILY == rhel ]]; then
    { pkg_install epel-release && pkg_install certbot; } || { die "certbot 安装失败"; return 1; }
  else
    pkg_install certbot || { die "certbot 安装失败"; return 1; }
  fi

  write_cert_hooks

  if [[ -d /etc/letsencrypt/live/$DOMAIN ]]; then
    ok "已有 $DOMAIN 的证书，跳过申请"
  else
    info "申请证书（临时开放 80 端口）……"
    sh "$HOOK_DIR/pre/vpskit.sh"
    certbot certonly --standalone --non-interactive --agree-tos \
      -m "$EMAIL" -d "$DOMAIN" --key-type ecdsa
    local rc=$?
    sh "$HOOK_DIR/post/vpskit.sh"
    [[ $rc -eq 0 ]] || { die "证书申请失败（检查域名解析，或服务商是否拦了 80 端口）"; return 1; }
  fi

  RENEWED_LINEAGE="/etc/letsencrypt/live/$DOMAIN" sh "$HOOK_DIR/deploy/vpskit.sh"
  ok "证书已放到 $CERT_DIR"

  systemctl enable --now certbot-renew.timer >/dev/null 2>&1 \
    || systemctl enable --now certbot.timer >/dev/null 2>&1
  ok "自动续期定时器已开启"

  info "演练一次续期（测试环境，不影响正式证书）……"
  if certbot renew --dry-run --cert-name "$DOMAIN" >/dev/null 2>&1; then
    ok "续期演练通过"
  else
    warn "续期演练没通过，可以稍后手动运行：certbot renew --dry-run"
  fi
}

# ---------- 3. Reality 443 + Nginx ----------
xray_pubkey() {
  xray x25519 -i "$1" 2>/dev/null | awk -F': *' 'tolower($1) ~ /public|password/ {print $2; exit}'
}

step_reality() {
  [[ -s $CERT_DIR/fullchain.crt ]] || { die "还没有证书，请先运行第 2 项"; return 1; }
  ask_if_empty DOMAIN "节点域名"

  info "安装 Nginx（系统官方源）……"
  pkg_install nginx || { die "nginx 安装失败"; return 1; }

  # 伪装站标题取自域名（us2.example.com → Example），脚本里不写死任何名字
  local site_name; site_name=$(awk -F. '{print $(NF-1)}' <<< "$DOMAIN")
  site_name="${site_name^}"
  mkdir -p "$SITE_DIR"
  cat > "$SITE_DIR/index.html" <<EOF
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${site_name}</title>
<style>body{font-family:Georgia,serif;max-width:640px;margin:80px auto;padding:0 20px;color:#333;line-height:1.7}
h1{font-weight:normal;letter-spacing:.08em}p{color:#666}</style></head>
<body><h1>${site_name}</h1>
<p>Photography notes — light, streets, and quiet corners.</p>
<p>Updated occasionally.</p></body></html>
EOF
  command -v restorecon >/dev/null && restorecon -R "$SITE_DIR" 2>/dev/null

  cat > "$NGINX_CONFD/reality-site.conf" <<EOF
# Reality 回落站点：只监听本机，由 Xray 443 转发过来
server {
    listen 127.0.0.1:${FALLBACK_PORT} ssl http2;
    server_name ${DOMAIN};
    ssl_certificate     ${CERT_DIR}/fullchain.crt;
    ssl_certificate_key ${CERT_DIR}/private.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    root ${SITE_DIR};
    index index.html;
    location / { try_files \$uri \$uri/ =404; }
}
EOF
  nginx -t 2>/dev/null || { nginx -t; die "nginx 配置检查失败"; return 1; }
  systemctl enable --now nginx >/dev/null 2>&1 && systemctl reload nginx
  ok "Nginx 伪装站已在 127.0.0.1:${FALLBACK_PORT} 运行"

  info "安装 Xray（XTLS 官方安装脚本）……"
  local ver_args=()
  [[ -n $XRAY_VERSION ]] && ver_args=(--version "$XRAY_VERSION")
  bash -c "$(curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" \
    @ install "${ver_args[@]}" || { die "Xray 安装失败"; return 1; }

  if [[ -z $UUID ]]; then UUID=$(xray uuid); info "已生成新 UUID"; fi
  if [[ -z $REALITY_PRIVATE_KEY ]]; then
    REALITY_PRIVATE_KEY=$(xray x25519 | awk -F': *' 'tolower($1) ~ /private/ {print $2; exit}')
    info "已生成新 Reality 密钥"
  fi
  [[ -z $REALITY_SHORT_ID ]] && REALITY_SHORT_ID=$(openssl rand -hex 8)
  local pub; pub=$(xray_pubkey "$REALITY_PRIVATE_KEY")
  [[ -n $pub ]] || { die "Reality 私钥无效，无法算出公钥"; return 1; }
  save_conf

  mkdir -p "$(dirname "$XRAY_CONF")"
  [[ -f $XRAY_CONF ]] && cp "$XRAY_CONF" "$XRAY_CONF.bak.$(date +%Y%m%d%H%M%S)"
  cat > "$XRAY_CONF" <<EOF
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    {
      "tag": "reality-self",
      "listen": "0.0.0.0",
      "port": ${REALITY_PORT},
      "protocol": "vless",
      "settings": {
        "clients": [ { "id": "${UUID}", "flow": "xtls-rprx-vision" } ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
          "show": false,
          "dest": "127.0.0.1:${FALLBACK_PORT}",
          "xver": 0,
          "serverNames": [ "${DOMAIN}" ],
          "privateKey": "${REALITY_PRIVATE_KEY}",
          "shortIds": [ "${REALITY_SHORT_ID}" ]
        }
      },
      "sniffing": { "enabled": true, "destOverride": [ "http", "tls", "quic" ] }
    }
  ],
  "outbounds": [
    { "protocol": "freedom", "tag": "direct" },
    { "protocol": "blackhole", "tag": "block" }
  ],
  "routing": {
    "rules": [ { "type": "field", "ip": [ "geoip:private" ], "outboundTag": "block" } ]
  }
}
EOF
  xray run -test -config "$XRAY_CONF" >/dev/null 2>&1 \
    || { xray run -test -config "$XRAY_CONF"; die "Xray 配置检查失败"; return 1; }
  systemctl enable xray >/dev/null 2>&1
  systemctl restart xray
  sleep 1
  systemctl is-active --quiet xray || { die "Xray 没能启动：journalctl -u xray -n 30"; return 1; }
  ok "Reality ${REALITY_PORT} 已运行"
  fw_open ${REALITY_PORT}/tcp
  write_links
}

# ---------- 4. Hysteria2 ----------
step_hy2() {
  [[ -s $CERT_DIR/fullchain.crt ]] || { die "还没有证书，请先运行第 2 项"; return 1; }
  ask_if_empty DOMAIN "节点域名"
  local arch; arch=$(get_arch)
  [[ $arch == unsupported ]] && { die "不支持的 CPU 架构"; return 1; }

  local asset="hysteria-linux-$arch"
  local base="https://github.com/apernet/hysteria/releases/download/app/${HY2_VERSION}"
  local tmp sum official
  tmp=$(mktemp)

  info "下载 Hysteria2 ${HY2_VERSION}（$asset）……"
  curl -fL --retry 3 -o "$tmp" "$base/$asset" || { rm -f "$tmp"; die "下载失败"; return 1; }
  sum=$(sha256sum "$tmp" | awk '{print $1}')
  official=$(curl -fsL "$base/hashes.txt" 2>/dev/null \
    | awk -v f="$asset" '{n=$NF; sub(/^.*\//,"",n)} n==f {print $1; exit}')
  if [[ -n $official && $official == "$sum" ]]; then
    ok "哈希与官方发布页 hashes.txt 一致"
  elif [[ -n $official ]]; then
    rm -f "$tmp"
    die "哈希与官方 hashes.txt 不一致，已停止安装！文件：$sum  官方：$official"; return 1
  else
    warn "没取到官方 hashes.txt，无法比对。本次文件哈希：$sum"
    confirm "确认安装这个文件？" || { rm -f "$tmp"; return 1; }
  fi
  install -m 755 "$tmp" "$HY2_BIN"; rm -f "$tmp"

  id hysteria >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin hysteria
  chgrp hysteria "$CERT_DIR/private.key" && chmod 640 "$CERT_DIR/private.key"

  [[ -z $HY2_PASSWORD ]] && HY2_PASSWORD=$(openssl rand -base64 24 | tr -d '/+=')
  [[ -z $HY2_OBFS_PASSWORD ]] && HY2_OBFS_PASSWORD=$(openssl rand -base64 24 | tr -d '/+=')
  save_conf

  mkdir -p "$HY2_DIR"
  cat > "$HY2_CONF" <<EOF
listen: :${HY2_PORT}

tls:
  cert: ${CERT_DIR}/fullchain.crt
  key: ${CERT_DIR}/private.key

auth:
  type: password
  password: "${HY2_PASSWORD}"

obfs:
  type: salamander
  salamander:
    password: "${HY2_OBFS_PASSWORD}"
EOF
  chown root:hysteria "$HY2_CONF" && chmod 640 "$HY2_CONF"

  cat > /etc/systemd/system/hysteria-server.service <<EOF
[Unit]
Description=Hysteria2 Server
After=network-online.target
Wants=network-online.target

[Service]
User=hysteria
Group=hysteria
WorkingDirectory=${HY2_DIR}
Environment=HYSTERIA_LOG_LEVEL=info
Environment=HYSTERIA_DISABLE_UPDATE_CHECK=1
ExecStart=${HY2_BIN} server --config ${HY2_CONF}
Restart=on-failure
RestartSec=5
LimitNOFILE=1048576
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable hysteria-server >/dev/null 2>&1
  systemctl restart hysteria-server
  sleep 1
  systemctl is-active --quiet hysteria-server \
    || { die "Hysteria2 没能启动：journalctl -u hysteria-server -n 30"; return 1; }
  ok "Hysteria2 已运行（${HY2_PORT}/udp）"
  fw_open ${HY2_PORT}/udp
  write_links
}

# ---------- 节点链接（名称取子域名前缀，如 us2-Reality） ----------
write_links() {
  local pub="" label="${DOMAIN%%.*}"
  [[ -n $REALITY_PRIVATE_KEY ]] && command -v xray >/dev/null && pub=$(xray_pubkey "$REALITY_PRIVATE_KEY")
  {
    echo "# 节点链接（$(date '+%F %T')）"
    if [[ -n $UUID && -n $pub ]]; then
      echo "vless://${UUID}@${DOMAIN}:${REALITY_PORT}?encryption=none&flow=xtls-rprx-vision&security=reality&sni=${DOMAIN}&fp=chrome&pbk=${pub}&sid=${REALITY_SHORT_ID}&type=tcp#${label}-Reality"
    fi
    if [[ -n $HY2_PASSWORD && -x $HY2_BIN ]]; then
      echo "hysteria2://${HY2_PASSWORD}@${DOMAIN}:${HY2_PORT}/?sni=${DOMAIN}&obfs=salamander&obfs-password=${HY2_OBFS_PASSWORD}#${label}-Hy2"
    fi
  } > "$LINK_FILE"
  chmod 600 "$LINK_FILE"
  ok "节点链接已保存到 $LINK_FILE"
}

# ---------- 6. 状态 ----------
show_status() {
  echo
  echo "—— 服务 ——"
  local s
  for s in xray nginx hysteria-server fail2ban; do
    printf '  %-16s %s\n' "$s" "$(systemctl is-active $s 2>/dev/null)"
  done
  echo "—— 证书 ——"
  if [[ -s $CERT_DIR/fullchain.crt ]]; then
    local end days
    end=$(openssl x509 -enddate -noout -in "$CERT_DIR/fullchain.crt" | cut -d= -f2)
    days=$(( ($(date -d "$end" +%s) - $(date +%s)) / 86400 ))
    echo "  到期：$end（还剩 $days 天）"
  else
    echo "  还没有证书"
  fi
  echo "—— BBR ——"
  echo "  $(sysctl -n net.ipv4.tcp_congestion_control) / $(sysctl -n net.core.default_qdisc)"
  echo "—— 对外监听端口 ——"
  ss -tulnp 2>/dev/null | awk 'NR>1 && $5 !~ /^127\.|^\[::1\]/ {print "  "$1"  "$5"  "$7}'
  echo "—— 节点链接 ——"
  if [[ -f $LINK_FILE ]]; then sed 's/^/  /' "$LINK_FILE"; else echo "  （还没有）"; fi
  echo
}

# ---------- 菜单 ----------
menu() {
  clear
  cat <<EOF
==================================================
 VPS 一键搭建（自用）
 当前系统：$OS_NAME
 参数文件：$CONF_FILE
==================================================

 1. 系统基础设置（更新、BBR、时间同步、防火墙、SSH 仅密钥、fail2ban）
 2. 申请证书（certbot，自动续期）
 3. 安装 Reality 443 + Nginx 伪装站
 4. 安装 Hysteria2（锁定版本、校验哈希）
 5. 全部安装（新 VPS 选这个）
 6. 查看状态和节点链接
 0. 退出

EOF
  local n; read -rp "请输入数字:" n
  case $n in
    1) step_base ;;
    2) step_cert ;;
    3) step_reality ;;
    4) step_hy2 ;;
    5) wizard && step_base && step_cert && step_reality && step_hy2 && show_status ;;
    6) show_status ;;
    0) exit 0 ;;
    *) warn "无效选项" ;;
  esac
  echo; read -rp "按回车返回菜单……" _
}

main() {
  need_root
  detect_os
  load_conf
  while true; do menu; done
}

[[ "${BASH_SOURCE[0]}" == "$0" ]] && main "$@"
