#!/usr/bin/env bash
# Install optional external recon tools used by recon.py into ~/.local/bin.
# No binaries are committed to the repo. Targets are NASA VDP roots only.
set -euo pipefail

BIN_DIR="${HOME}/.local/bin"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
mkdir -p "$BIN_DIR"

arch="$(uname -m)"
case "$arch" in
  x86_64) goarch="amd64" ;;
  aarch64|arm64) goarch="arm64" ;;
  *) echo "unsupported architecture: $arch" >&2; exit 1 ;;
esac

fetch_latest_zip() {
  local repo="$1" name="$2" url
  url="$(curl -fsSL "https://api.github.com/repos/${repo}/releases/latest" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); a=[x for x in d["assets"] if "linux_'"$goarch"'" in x["name"] and x["name"].endswith(".zip")]; print(a[0]["browser_download_url"])')"
  echo "[*] downloading ${name} ..."
  curl -fsSL --retry 2 -o "${TMP_DIR}/${name}.zip" "$url"
  unzip -oq "${TMP_DIR}/${name}.zip" -d "${TMP_DIR}/${name}"
  local bin
  bin="$(find "${TMP_DIR}/${name}" -type f -name "${name}" | head -n 1)"
  [ -n "$bin" ] || { echo "binary not found for ${name}" >&2; exit 1; }
  install -m 0755 "$bin" "${BIN_DIR}/${name}"
}

fetch_latest_zip projectdiscovery/subfinder subfinder
fetch_latest_zip projectdiscovery/httpx httpx
fetch_latest_zip projectdiscovery/nuclei nuclei

# tomnomnom/waybackurls distributes a Linux tarball, not a zip.
echo "[*] downloading waybackurls ..."
wb_url="$(curl -fsSL "https://api.github.com/repos/tomnomnom/waybackurls/releases/latest" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); a=[x for x in d["assets"] if "linux_'"$goarch"'" in x["name"] and x["name"].endswith(".tgz")]; print(a[0]["browser_download_url"])')"
curl -fsSL --retry 2 -o "${TMP_DIR}/waybackurls.tgz" "$wb_url"
tar -xzf "${TMP_DIR}/waybackurls.tgz" -C "${TMP_DIR}"
install -m 0755 "${TMP_DIR}/waybackurls" "${BIN_DIR}/waybackurls"

echo "[*] updating nuclei templates ..."
"${BIN_DIR}/nuclei" -update-templates -disable-update-check >/dev/null 2>&1 || true

# AuthSlicer is referenced for its header payload set; recon.py integrates the
# payloads into its own rate-limited engine rather than invoking the upstream script.
if [ ! -d "${HOME}/.local/share/security-tools/AuthSlicer" ]; then
  mkdir -p "${HOME}/.local/share/security-tools"
  git clone -q https://github.com/innocentx0/AuthSlicer.git "${HOME}/.local/share/security-tools/AuthSlicer"
fi

echo "[+] installed into ${BIN_DIR}:"
for t in subfinder httpx nuclei waybackurls; do
  printf '  %-10s %s\n' "$t" "$(${BIN_DIR}/$t -version 2>&1 | head -n 1 | tr -d '\r')"
done
echo "[+] AuthSlicer reference: ${HOME}/.local/share/security-tools/AuthSlicer"
