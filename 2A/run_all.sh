#!/bin/bash
# 七题回归：编译全部靶子并逐个跑 exp，最后给出 PASS/FAIL 汇总
BASE="$(cd "$(dirname "$0")" && pwd)"
cd "$BASE" || exit 1

make -C targets clean >/dev/null 2>&1
make -C targets >/tmp/build_$$.log 2>&1 || { echo "BUILD FAILED"; tail -20 "/tmp/build_$$.log"; exit 1; }

echo "=== 溢出偏移复核 ==="
python3 exp/measure_offsets.py
echo

PASS=0; FAIL=0; FAILED=""
for t in ret2text ret2shellcode ret2syscall ret2libc1 ret2libc2 ret2libc3 dlresolve; do
  python3 "exp/$t.py" >"/tmp/out_$$_$t.txt" 2>&1
  rc=$?
  if [ "$rc" -eq 0 ]; then
    echo "[PASS] $t"
    grep -E 'PWNED|uid=' "/tmp/out_$$_$t.txt" | head -2 | sed 's/^/       /'
    PASS=$((PASS + 1))
  else
    echo "[FAIL] $t (rc=$rc)"
    tail -5 "/tmp/out_$$_$t.txt" | sed 's/^/       /'
    FAIL=$((FAIL + 1)); FAILED="$FAILED $t"
  fi
done

echo
echo "=== 汇总: PASS=$PASS FAIL=$FAIL${FAILED:+  (失败:$FAILED)} ==="
exit $FAIL
