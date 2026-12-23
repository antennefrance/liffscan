#!/usr/bin/env bash
# 模擬アプリ 6 種（3 方式 × 脆弱 / 安全）に対して liffscan を実行し、期待どおりか確認する。
#   ./examples/e2e.sh [liffscan バイナリ]
# 必要: Docker（または --zap local）、Chrome、python3
set -u
cd "$(dirname "$0")/.."
BIN="${1:-target/release/liffscan}"
WORK="$(mktemp -d)"
export LIFFSCAN_HOME="$WORK/home" LIFFSCAN_OTHER_USER_ID=Uvictim0000000000000000000000002
PORT=9000
fail=0

# 方式 / 安全版か / 期待する判定 / 期待する「脆弱」件数
CASES=(
  "id_token||IdToken|6"
  "id_token|--secure|IdToken|0"
  "exchange||Exchange|5"
  "exchange|--secure|Exchange|0"
  "user_id||UserId|2"
  "user_id|--secure|UserId|2"
)

for c in "${CASES[@]}"; do
  IFS='|' read -r pattern secure want_pattern want_vuln <<<"$c"
  python3 examples/mock_liff_app.py --pattern "$pattern" $secure --port $PORT >"$WORK/mock.log" 2>&1 &
  mock=$!
  for _ in $(seq 1 50); do curl -sf "http://127.0.0.1:$PORT/liff/" >/dev/null && break; sleep 0.2; done
  rm -rf "$LIFFSCAN_HOME/profile"
  out="$WORK/r-$pattern$secure"
  # 追加の引数は LIFFSCAN_E2E_ARGS で渡せる（例: "--zap local"）
  # shellcheck disable=SC2086
  "$BIN" scan "http://localhost:$PORT/liff/" --headless --login-timeout 60 ${LIFFSCAN_E2E_ARGS:-} -o "$out" </dev/null >"$out.log" 2>&1
  kill $mock 2>/dev/null; wait $mock 2>/dev/null
  got=$(python3 -c "
import json,sys
d=json.load(open('$out/report.json'))
print(d['detected']['pattern'], sum(f['verdict']=='Vulnerable' for f in d['auth_findings']))" 2>/dev/null || echo "NO_REPORT -")
  read -r got_pattern got_vuln <<<"$got"
  if [[ "$got_pattern" == "$want_pattern" && "$got_vuln" == "$want_vuln" ]]; then
    echo "PASS  $pattern ${secure:-(vulnerable)}: $got_pattern, 脆弱 $got_vuln 件"
  else
    echo "FAIL  $pattern ${secure:-(vulnerable)}: 期待 $want_pattern/$want_vuln, 実際 $got_pattern/$got_vuln  (ログ: $out.log)"
    fail=1
  fi
done
exit $fail
