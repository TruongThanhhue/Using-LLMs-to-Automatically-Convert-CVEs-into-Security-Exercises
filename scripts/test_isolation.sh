#!/bin/bash
# Cách dùng: ./test_isolation.sh "<URL_user1>" "<URL_user2>"
# URL lấy nguyên văn từ CTFd, dạng http://127.0.0.1:PORT/?token=TOKEN
set -u
U1="$1"; U2="$2"

parse() { # in ra: host:port token
  local url="$1"
  local base="${url%%\?*}"
  local tok="${url##*token=}"
  echo "${base%/}" "$tok"
}
read BASE1 TOK1 <<<"$(parse "$U1")"
read BASE2 TOK2 <<<"$(parse "$U2")"

code() { curl -s -o /dev/null -w "%{http_code}" "$1"; }
check() { # tên, kỳ vọng, thực tế
  if [ "$2" = "$3" ]; then echo "PASS  $1 (=$3)"; else echo "FAIL  $1 (kỳ vọng $2, nhận $3)"; fi
}

check "U1: không token"        403 "$(code "$BASE1/")"
check "U1: token đoán (4)"     403 "$(code "$BASE1/?token=4")"
check "U1: token sai"          403 "$(code "$BASE1/?token=0123456789abcdef0123456789abcdef")"
check "U1: token đúng"         302 "$(code "$BASE1/?token=$TOK1")"
check "U2: token đúng"         302 "$(code "$BASE2/?token=$TOK2")"
check "Token U2 trên cổng U1"  403 "$(code "$BASE1/?token=$TOK2")"
check "Token U1 trên cổng U2"  403 "$(code "$BASE2/?token=$TOK1")"
