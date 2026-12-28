#!/usr/bin/env bash
set -euo pipefail
[[ "$RUNNER_ENVIRONMENT" == github-hosted && "$GITHUB_REF" == refs/heads/main && -c /dev/kvm ]]
umask 077
src="$PWD/tools/validation/domain"
reader="$PWD/reader"
cd "$(mktemp -d "$RUNNER_TEMP/lab.XXXXXXXX")"
df -h .
test "$(df -BG --output=avail . | tail -1 | tr -dc 0-9)" -ge 47
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils genisoimage socat tesseract-ocr > install.log
curl --fail --retry 3 -sSL --proto '=https' --max-time 600 -o server.iso https://software-static.download.prss.microsoft.com/sg/download/888969d5-f34g-4e03-ac9d-1f9786c66749/SERVER_EVAL_x64FRE_en-us.iso
test "$(stat -c %s server.iso)" = 5044094976
echo '3e4fa6d8507b554856fc9ca6079cc402df11a8b79344871669f0251535255325  server.iso' | sha256sum -c -
secret="Tmp!9$(openssl rand -hex 18)"
echo "::add-mask::$secret"
sudo runuser -u "$USER" -g kvm -- test -w /dev/kvm
# No uplink, host IP, forwarding or exposed VM management port.
sudo ip link add labbr type bridge
sudo sysctl -q -w net.ipv6.conf.labbr.disable_ipv6=1
sudo ip link set labbr up
nodes=(DC1 SOURCE1 COLLECT1)
cleanup() {
  for n in "${nodes[@]}"; do
    if [[ -S "$n.sock" ]]; then echo quit | socat - UNIX-CONNECT:"$n.sock" >/dev/null || true; fi
  done
}
trap cleanup EXIT
i=0
for n in "${nodes[@]}"; do
  i=$((i+1))
  mkdir "$n"
  sed -e "s/LABNAME/$n/g" -e "s/LABPASS/$secret/g" "$src/answer.xml" > "$n/Autounattend.xml"
  sed "s/LABPASS/$secret/g" "$src/guest.ps1" > "$n/guest.ps1"
  if [[ "$n" == COLLECT1 ]]; then cp -r "$reader" "$n/reader"; fi
  genisoimage -quiet -J -joliet-long -R -V GNYLAB -o "$n.iso" "$n"
  sudo ip tuntap add "gt$i" mode tap user "$USER"
  sudo ip link set "gt$i" master labbr up
  qemu-img create -q -f qcow2 "$n.img" 42G
  touch "$n.log"
  sudo runuser -u "$USER" -g kvm -- qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 3400 -rtc base=utc -display none -daemonize \
    -monitor unix:"$n.sock",server=on,wait=off -serial file:"$n.log" -boot order=c,once=d \
    -drive file="$n.img",format=qcow2,if=ide,index=0,cache=writeback \
    -drive file=server.iso,media=cdrom,if=ide,index=2,readonly=on \
    -drive file="$n.iso",media=cdrom,if=ide,index=3,readonly=on \
    -netdev tap,id=lan,ifname="gt$i",script=no,downscript=no -device e1000,netdev=lan,mac=52:54:00:10:00:0$i
done
tail -n+1 -F DC1.log SOURCE1.log COLLECT1.log &
for tick in {1..120}; do
  sleep 15
  if grep -q 'Forwarded 4771' COLLECT1.log && [[ ! -f matched ]]; then
    stamp=$(awk '/Source 4625/{print $NF}' SOURCE1.log)
    [[ -n "$stamp" && "$stamp" == "$(awk '/Forwarded 4625/{print $NF}' COLLECT1.log)" ]]
    stamp=$(awk '/Source 4771/{print $NF}' DC1.log)
    [[ -n "$stamp" && "$stamp" == "$(awk '/Forwarded 4771/{print $NF}' COLLECT1.log)" ]]
    echo "Matched both source and collector timestamps"
    touch matched
    echo 'Both domain Security events matched at the collector.' >> "$GITHUB_STEP_SUMMARY"
  fi
  if grep -q 'LAB PASSED' COLLECT1.log; then test -f matched; cat COLLECT1.log; exit 0; fi
  if grep -q 'LAB FAILED' *.log; then cat DC1.log SOURCE1.log COLLECT1.log; exit 1; fi
  if ((tick % 8 == 0)); then
    for n in "${nodes[@]}"; do
      du -h "$n.img"
      if ((tick >= 24)) && [[ $(du -m "$n.img" | cut -f1) -lt 100 ]]; then exit 1; fi
      if [[ ! -s "$n.log" ]]; then
        echo 'screendump screen.ppm' | socat - UNIX-CONNECT:"$n.sock" >/dev/null
        tesseract screen.ppm stdout 2>/dev/null | grep -Ei 'setup|install|error|language|select|getting|prepar|device|disk|windows|region' | head -8 || true
      fi
    done
  fi
done
exit 1
