#!/bin/bash
#===============================================================================
# NaiveProxy 脚本自动化测试套件 (无需 root，不修改宿主机状态)
# 覆盖：输入校验、配置解析、原子写入、ACME 配置读写、嵌入钩子语法、
#       多域名/多端口 Caddyfile 生成 + caddy validate/fmt + 实时 SNI/探测/重载验证
#===============================================================================

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMPDIR_TEST="$(mktemp -d)"
PASS=0
FAIL=0
CADDY_PID=""
HTTP_PID=""
HTTP_PID2=""

cleanup() {
    if [[ -n ${CADDY_PID:-} ]]; then kill "$CADDY_PID" 2>/dev/null || true; wait "$CADDY_PID" 2>/dev/null || true; fi
    if [[ -n ${HTTP_PID:-} ]]; then kill "$HTTP_PID" 2>/dev/null || true; wait "$HTTP_PID" 2>/dev/null || true; fi
    if [[ -n ${HTTP_PID2:-} ]]; then kill "$HTTP_PID2" 2>/dev/null || true; wait "$HTTP_PID2" 2>/dev/null || true; fi
    rm -rf "$TMPDIR_TEST"
}
trap cleanup EXIT

assert_ok() {
    local desc=$1
    shift
    if "$@"; then
        PASS=$((PASS + 1))
    else
        echo "[FAIL] $desc" >&2
        FAIL=$((FAIL + 1))
    fi
}

assert_fail() {
    local desc=$1
    shift
    if ! "$@"; then
        PASS=$((PASS + 1))
    else
        echo "[FAIL] $desc (expected failure, got success)" >&2
        FAIL=$((FAIL + 1))
    fi
}

assert_eq() {
    local desc=$1 expect=$2 actual=$3
    if [[ $expect == "$actual" ]]; then
        PASS=$((PASS + 1))
    else
        echo "[FAIL] $desc: expected '$expect', got '$actual'" >&2
        FAIL=$((FAIL + 1))
    fi
}

# shellcheck source=../naiveproxy.sh
source "$REPO_ROOT/naiveproxy.sh"

# 1. 输入校验测试
assert_ok   "valid_user normal" valid_user "alice_01"
assert_fail "valid_user short"  valid_user "ab"
assert_fail "valid_user colon"  valid_user "a:b"

assert_ok   "valid_pass normal" valid_pass "Abc_123.~-"
assert_fail "valid_pass space"  valid_pass "bad pass"
assert_fail "valid_pass short"  valid_pass "1234"

assert_ok   "valid_domain standard" valid_domain "proxy.example.com"
assert_ok   "valid_domain punycode" valid_domain "sub.xn--fiqs8s"
assert_fail "valid_domain rejects IPv4" valid_domain "1.2.3.44"
assert_fail "valid_domain rejects numeric TLD" valid_domain "a.12"
assert_fail "valid_domain rejects hyphen TLD" valid_domain "a.-b"

assert_ok   "valid_ipv4 valid"   valid_ipv4 "127.0.0.1"
assert_ok   "valid_ipv4 max"     valid_ipv4 "255.255.255.0"
assert_fail "valid_ipv4 >255"    valid_ipv4 "999.999.999.999"

assert_ok   "valid_ipv6_literal" valid_ipv6_literal "[::1]"
assert_fail "valid_ipv6 bare"    valid_ipv6_literal "::1"

assert_ok   "valid_port 443"   valid_port "443"
assert_fail "valid_port 0443"  valid_port "0443"
assert_fail "valid_port 65536" valid_port "65536"

assert_ok   "valid_email normal"       valid_email "admin@example.com"
assert_fail "valid_email leading dash" valid_email "-admin@example.com"
assert_fail "valid_email pipe"         valid_email "a|b@example.com"

assert_eq "normalize_backend uppercase HTTPS" "example.com" "$(normalize_backend "HTTPS://Example.COM/path?a=1")"
assert_eq "normalize_backend preserves http"  "http://127.0.0.1:8080" "$(normalize_backend "HTTP://127.0.0.1:8080/index")"
assert_eq "normalize_backend bare domain"     "speed.cloudflare.com" "$(normalize_backend "  Speed.Cloudflare.Com  ")"
assert_eq "backend_url https default"         "https://speed.cloudflare.com" "$(backend_url "speed.cloudflare.com")"
assert_eq "backend_url http preserved"        "http://127.0.0.1:8080" "$(backend_url "http://127.0.0.1:8080")"

assert_ok   "valid_backend domain"        valid_backend "speed.cloudflare.com"
assert_ok   "valid_backend http ipv4"     valid_backend "http://127.0.0.1:8080"
assert_ok   "valid_backend ipv6 port"     valid_backend "[::1]:8080"
assert_fail "valid_backend invalid ipv4"  valid_backend "999.999.999.999"
assert_fail "valid_backend broken scheme" valid_backend "https:"

assert_eq "urlencode space" "a%20b" "$(urlencode "a b")"
assert_eq "mask_secret long" "ab****ef" "$(mask_secret "abcdef")"
assert_eq "mask_secret short" "****" "$(mask_secret "abc")"

# 2. write_file_atomic 自动建父目录 (修复卸载后重装崩溃)
MISSING_DEST="$TMPDIR_TEST/deleted_dir/sub/users.conf"
write_missing_dest_test() {
    echo "ok" | write_file_atomic "$MISSING_DEST" 600
}
assert_ok "write_file_atomic creates missing parent dir" write_missing_dest_test
assert_eq "write_file_atomic content" "ok" "$(cat "$MISSING_DEST")"
assert_eq "write_file_atomic mode 600" "600" "$(stat -c '%a' "$MISSING_DEST")"

# 3. 配置保存/加载 (含旧版 : 格式与新版 5 字段 | 格式)
CONFIG_DIR="$TMPDIR_TEST/etc_naiveproxy"
USERS_FILE="$CONFIG_DIR/users.conf"
DOMAINS_FILE="$CONFIG_DIR/domains.conf"
PORTS_FILE="$CONFIG_DIR/ports.conf"
FW_STATE_FILE="$CONFIG_DIR/firewall.state"
FW_PREF_FILE="$CONFIG_DIR/firewall.pref"
ACME_HOOK="$CONFIG_DIR/acme-hook.sh"
CADDYFILE="$CONFIG_DIR/Caddyfile"
BACKUP_CADDYFILE="$CONFIG_DIR/reCaddyfile"
UPSTREAM_CADDY="$CONFIG_DIR/upstream.caddy"
FALLBACK_CERT_DIR="$CONFIG_DIR/certs/_fallback"
FALLBACK_CERT="$FALLBACK_CERT_DIR/cert.crt"
FALLBACK_KEY="$FALLBACK_CERT_DIR/private.key"
NAIVE_DIR="$TMPDIR_TEST/root_naive"
ACME_HOME="$TMPDIR_TEST/acme_home"
ACME_BIN="$ACME_HOME/acme.sh"
RUN_DIR="$TMPDIR_TEST/run_naiveproxy"
ADMIN_SOCK="$RUN_DIR/admin.sock"
mkdir -p "$CONFIG_DIR/certs" "$NAIVE_DIR" "$ACME_HOME" "$RUN_DIR"

cat > "$DOMAINS_FILE" <<'EOF'
# legacy + new
legacy.example.com:example.org:/tmp/c.crt:/tmp/k.key
new.example.com|http://127.0.0.1:8080|/tmp/c2.crt|/tmp/k2.key|manual
EOF
load_config
assert_eq "load legacy domain backend" "example.org" "${DOMAIN_BACKEND["legacy.example.com"]:-}"
assert_eq "load new http backend"      "http://127.0.0.1:8080" "${DOMAIN_BACKEND["new.example.com"]:-}"
assert_eq "load cert source manual"    "manual" "${DOMAIN_CERT_SRC["new.example.com"]:-}"

# 4. caddyfile_ports 排除 80 端口
cat > "$CADDYFILE" <<'EOF'
:80 {
	respond "ok"
}
:443, :8443 {
	respond "ok"
}
a.example.com:443, a.example.com:8443 {
	respond "ok"
}
EOF
assert_eq "caddyfile_ports ignores 80" $'443\n8443' "$(caddyfile_ports)"

# 5. acme_conf_get / acme_conf_set 与托管边界
mkdir -p "$ACME_HOME/a.example.com_ecc"
CONF_A="$ACME_HOME/a.example.com_ecc/a.example.com.conf"
printf "Le_Domain='a.example.com'\nLe_Webroot='no'\nLe_RealFullChainPath='%s'\n" "$CONFIG_DIR/certs/a.example.com/cert.crt" > "$CONF_A"
assert_ok "acme_conf_set base64" acme_conf_set "$CONF_A" Le_ReloadCmd "$ACME_RELOAD_CMD" base64
assert_eq "acme_conf_get base64" "$ACME_RELOAD_CMD" "$(acme_conf_get "$CONF_A" Le_ReloadCmd)"
assert_ok "acme_conf_set backslash literal" acme_conf_set "$CONF_A" Test_Escape 'a\nb\tc'
assert_eq "acme_conf_get backslash literal" 'a\nb\tc' "$(acme_conf_get "$CONF_A" Test_Escape)"
assert_ok "acme_conf_is_ecc" acme_conf_is_ecc "$CONF_A"

DOMAIN_CERT["a.example.com"]="$CONFIG_DIR/certs/a.example.com/cert.crt"
DOMAIN_CERT_SRC["a.example.com"]="acme"
assert_ok "is_acme_managed_domain true for acme" is_acme_managed_domain "a.example.com"
DOMAIN_CERT["a.example.com"]=""
DOMAIN_CERT_SRC["a.example.com"]=""
assert_ok "is_acme_managed_domain true when DOMAIN_CERT cleared (reinstall -> manual fix)" is_acme_managed_domain "a.example.com"
DOMAIN_CERT["a.example.com"]="$CONFIG_DIR/certs/a.example.com/cert.crt"
DOMAIN_CERT_SRC["a.example.com"]="manual"
assert_fail "is_acme_managed_domain false for manual" is_acme_managed_domain "a.example.com"

# 5b. ::ffff: 过滤、ufw 无协议后缀正则、CLI help 非 root 退出码
filtered_v6=$(printf '::ffff:1.2.3.4\n64:ff9b::1.2.3.4\n2a00:1098:2b::1\n2603:c020:c:10aa::1\n' | filter_real_ipv6_addrs)
assert_eq "filter_real_ipv6_addrs keeps only real IPv6" "2603:c020:c:10aa::1" "$filtered_v6"

test_ufw_bare_port() {
    ufw() {
        printf 'To                         Action      From\n--                         ------      ----\n443                        ALLOW       Anywhere\n'
    }
    fw_rule_exists ufw 443 tcp && fw_rule_exists ufw 443 udp
}
assert_ok "fw_rule_exists matches bare ufw allow port" test_ufw_bare_port
assert_ok "CLI help exits 0 without root" bash "$REPO_ROOT/naiveproxy.sh" help

# 6. 证书状态与公私钥匹配校验
mkdir -p "$CONFIG_DIR/certs/a.example.com" "$CONFIG_DIR/certs/b.example.com"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$CONFIG_DIR/certs/a.example.com/private.key" \
    -out "$CONFIG_DIR/certs/a.example.com/cert.crt" \
    -days 60 -nodes -subj "/CN=a.example.com" -addext "subjectAltName=DNS:a.example.com" >/dev/null 2>&1
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$CONFIG_DIR/certs/b.example.com/private.key" \
    -out "$CONFIG_DIR/certs/b.example.com/cert.crt" \
    -days 60 -nodes -subj "/CN=b.example.com" -addext "subjectAltName=DNS:b.example.com" >/dev/null 2>&1

assert_ok   "validate_cert_key_pair matching" validate_cert_key_pair "$CONFIG_DIR/certs/a.example.com/cert.crt" "$CONFIG_DIR/certs/a.example.com/private.key"
assert_fail "validate_cert_key_pair mismatched" validate_cert_key_pair "$CONFIG_DIR/certs/a.example.com/cert.crt" "$CONFIG_DIR/certs/b.example.com/private.key"

echo "not-a-cert" > "$TMPDIR_TEST/bad.crt"
assert_ok "get_cert_status_desc corrupt cert reports invalid" grep -q "无效/损坏" <<< "$(get_cert_status_desc "$TMPDIR_TEST/bad.crt")"

# 7. 嵌入式 acme-hook.sh 语法检查 (及 shellcheck -s sh)
write_acme_hook
assert_ok "acme-hook.sh sh -n" sh -n "$ACME_HOOK"
assert_ok "acme-hook.sh has reload handler" grep -q "reload)" "$ACME_HOOK"
# shellcheck disable=SC2016
assert_ok "acme-hook.sh handles ps dash unit" grep -Fq '[ "$unit" = "-" ]' "$ACME_HOOK"
if command -v shellcheck &>/dev/null; then
    assert_ok "acme-hook.sh shellcheck -s sh" shellcheck -s sh "$ACME_HOOK"
fi

# 8. Caddyfile 生成 + caddy validate + caddy fmt + 实时多域名 SNI / 探测 / 热重载测试
CADDY_TAR=""
if [[ -f $REPO_ROOT/assets/caddy2-naive-linux-amd64.tar.gz && $(uname -m) == x86_64 ]]; then
    CADDY_TAR="$REPO_ROOT/assets/caddy2-naive-linux-amd64.tar.gz"
elif [[ -f $REPO_ROOT/assets/caddy2-naive-linux-arm64.tar.gz && $(uname -m) =~ ^(aarch64|arm64)$ ]]; then
    CADDY_TAR="$REPO_ROOT/assets/caddy2-naive-linux-arm64.tar.gz"
fi

check_caddy_fmt_clean() {
    local out
    out=$("$BINARY" validate --config "$CADDYFILE" --adapter caddyfile 2>&1)
    ! grep -q "Caddyfile input is not formatted" <<< "$out"
}

alloc_free_ports() {
    python3 -c '
import socket, sys
count = int(sys.argv[1])
dual = len(sys.argv) > 2 and sys.argv[2] == "dual"
socks = []
ports = []
while len(ports) < count:
    st = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    st.bind(("127.0.0.1", 0))
    p = st.getsockname()[1]
    if dual:
        su = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            su.bind(("127.0.0.1", p))
        except OSError:
            st.close()
            su.close()
            continue
        socks.append(su)
    socks.append(st)
    ports.append(str(p))
for s in socks:
    s.close()
print(" ".join(ports))
' "$@"
}

if [[ -n $CADDY_TAR ]]; then
    tar -zxf "$CADDY_TAR" -C "$TMPDIR_TEST" caddy
    BINARY="$TMPDIR_TEST/caddy"
    chmod 755 "$BINARY"

    read -r BACK_PORT_A BACK_PORT_B < <(alloc_free_ports 2)
    read -r PROXY_PORT_1 PROXY_PORT_2 < <(alloc_free_ports 2 dual)

    # 启动两个本地 HTTP 后端模拟不同域名的独立伪装站
    mkdir -p "$TMPDIR_TEST/site_a" "$TMPDIR_TEST/site_b"
    echo "CAMOUFLAGE_SITE_A" > "$TMPDIR_TEST/site_a/index.html"
    echo "CAMOUFLAGE_SITE_B" > "$TMPDIR_TEST/site_b/index.html"
    python3 -m http.server "$BACK_PORT_A" --bind 127.0.0.1 -d "$TMPDIR_TEST/site_a" >/dev/null 2>&1 &
    HTTP_PID=$!
    python3 -m http.server "$BACK_PORT_B" --bind 127.0.0.1 -d "$TMPDIR_TEST/site_b" >/dev/null 2>&1 &
    HTTP_PID2=$!

    USER_PASS=(["alice"]="Pass_12345" ["bob"]="BobPass_67890")
    USER_EMAIL=(["alice"]="alice@example.com" ["bob"]="bob@example.com")
    save_users

    DOMAIN_BACKEND=(["a.example.com"]="http://127.0.0.1:${BACK_PORT_A}" ["b.example.com"]="http://127.0.0.1:${BACK_PORT_B}")
    DOMAIN_CERT=(["a.example.com"]="$CONFIG_DIR/certs/a.example.com/cert.crt" ["b.example.com"]="$CONFIG_DIR/certs/b.example.com/cert.crt")
    DOMAIN_KEY=(["a.example.com"]="$CONFIG_DIR/certs/a.example.com/private.key" ["b.example.com"]="$CONFIG_DIR/certs/b.example.com/private.key")
    DOMAIN_CERT_SRC=(["a.example.com"]="acme" ["b.example.com"]="manual")
    save_domains

    PROXY_PORTS=("$PROXY_PORT_1" "$PROXY_PORT_2")
    save_ports

    printf '# optional upstream drop-in\n' > "$UPSTREAM_CADDY"
    assert_ok "generate_caddyfile multi-domain multi-port with upstream.caddy" generate_caddyfile 80
    assert_ok "Caddyfile includes upstream.caddy import" grep -Fq "import $UPSTREAM_CADDY" "$CADDYFILE"
    assert_ok "caddy fmt has zero formatting warnings" check_caddy_fmt_clean

    # 实时启动 Caddy 校验 SNI 证书隔离、多用户并发鉴权、大小写 SNI、UDP 监听、裸 IP 阻断及热重载
    "$BINARY" run --config "$CADDYFILE" --adapter caddyfile >"$TMPDIR_TEST/caddy.log" 2>&1 &
    CADDY_PID=$!
    sleep 1

    sni_a_subj=$(openssl s_client -connect "127.0.0.1:${PROXY_PORT_1}" -servername a.example.com </dev/null 2>/dev/null | openssl x509 -noout -subject || true)
    sni_b_subj=$(openssl s_client -connect "127.0.0.1:${PROXY_PORT_1}" -servername b.example.com </dev/null 2>/dev/null | openssl x509 -noout -subject || true)
    bare_subj=$(openssl s_client -connect "127.0.0.1:${PROXY_PORT_1}" -noservername </dev/null 2>/dev/null | openssl x509 -noout -subject || true)
    assert_ok "TLS SNI a.example.com serves a cert" grep -q "a.example.com" <<< "$sni_a_subj"
    assert_ok "TLS SNI b.example.com serves b cert" grep -q "b.example.com" <<< "$sni_b_subj"
    assert_ok "Bare IP serves localhost fallback cert (no domain leak)" grep -q "localhost" <<< "$bare_subj"

    # 校验 HTTP/3 UDP 端口监听
    udp_list=$(ss -Hulnp 2>/dev/null | grep "pid=${CADDY_PID}," || true)
    assert_ok "Caddy listens UDP (HTTP/3) on primary port" grep -q ":${PROXY_PORT_1}[[:space:]]" <<< "$udp_list"
    assert_ok "Caddy listens UDP (HTTP/3) on secondary port" grep -q ":${PROXY_PORT_2}[[:space:]]" <<< "$udp_list"

    body_a=$(curl -sk --resolve "a.example.com:${PROXY_PORT_1}:127.0.0.1" "https://a.example.com:${PROXY_PORT_1}/" || true)
    body_b=$(curl -sk --resolve "b.example.com:${PROXY_PORT_1}:127.0.0.1" "https://b.example.com:${PROXY_PORT_1}/" || true)
    body_upper=$(curl -sk --resolve "A.EXAMPLE.COM:${PROXY_PORT_1}:127.0.0.1" "https://A.EXAMPLE.COM:${PROXY_PORT_1}/" || true)
    probe_a=$(curl -sk --proxy-insecure --resolve "a.example.com:${PROXY_PORT_1}:127.0.0.1" -x "https://bad:bad@a.example.com:${PROXY_PORT_1}" http://example.org/ || true)
    probe_b=$(curl -sk --proxy-insecure --resolve "b.example.com:${PROXY_PORT_1}:127.0.0.1" -x "https://bad:bad@b.example.com:${PROXY_PORT_1}" http://example.org/ || true)
    assert_eq "GET a.example.com returns site A" "CAMOUFLAGE_SITE_A" "$body_a"
    assert_eq "GET b.example.com returns site B" "CAMOUFLAGE_SITE_B" "$body_b"
    assert_eq "GET uppercase A.EXAMPLE.COM returns site A" "CAMOUFLAGE_SITE_A" "$body_upper"
    assert_eq "Invalid-auth CONNECT probe on a returns site A" "CAMOUFLAGE_SITE_A" "$probe_a"
    assert_eq "Invalid-auth CONNECT probe on b returns site B" "CAMOUFLAGE_SITE_B" "$probe_b"
    assert_fail "Bare IP GET is aborted" curl -sk --max-time 3 "https://127.0.0.1:${PROXY_PORT_1}/"

    # 校验多用户 (alice 与 bob) 及大写 SNI 建立 HTTP/2 CONNECT 隧道 (200)
    connect_alice=$(curl -svk --proxy-http2 --proxytunnel --proxy-insecure --max-time 3 \
        --resolve "a.example.com:${PROXY_PORT_1}:127.0.0.1" \
        -x "https://alice:Pass_12345@a.example.com:${PROXY_PORT_1}" \
        "http://127.0.0.1:${BACK_PORT_A}/" 2>&1 || true)
    assert_ok "Valid HTTP/2 CONNECT tunnel via alice on primary port" grep -q "CONNECT tunnel established, response 200" <<< "$connect_alice"

    connect_bob=$(curl -svk --proxy-http2 --proxytunnel --proxy-insecure --max-time 3 \
        --resolve "b.example.com:${PROXY_PORT_2}:127.0.0.1" \
        -x "https://bob:BobPass_67890@b.example.com:${PROXY_PORT_2}" \
        "http://127.0.0.1:${BACK_PORT_A}/" 2>&1 || true)
    assert_ok "Valid HTTP/2 CONNECT tunnel via bob on secondary port" grep -q "CONNECT tunnel established, response 200" <<< "$connect_bob"

    connect_upper=$(curl -svk --proxy-http2 --proxytunnel --proxy-insecure --max-time 3 \
        --resolve "A.EXAMPLE.COM:${PROXY_PORT_1}:127.0.0.1" \
        -x "https://alice:Pass_12345@A.EXAMPLE.COM:${PROXY_PORT_1}" \
        "http://127.0.0.1:${BACK_PORT_A}/" 2>&1 || true)
    assert_ok "Valid HTTP/2 CONNECT tunnel with uppercase SNI" grep -q "CONNECT tunnel established, response 200" <<< "$connect_upper"

    # 校验 Unix Socket 零中断热重载
    assert_ok "Caddy reload via private unix socket" "$BINARY" reload --force --config "$CADDYFILE" --adapter caddyfile --address "unix/$ADMIN_SOCK" >/dev/null 2>&1

    kill "$HTTP_PID2" 2>/dev/null || true
    wait "$HTTP_PID2" 2>/dev/null || true
    HTTP_PID2=""
else
    echo "[SKIP] 未找到本机架构的预编译 Caddy 压缩包，跳过实时 Caddy 测试"
fi

echo "测试完成: PASS=$PASS FAIL=$FAIL"
[[ $FAIL -eq 0 ]]
