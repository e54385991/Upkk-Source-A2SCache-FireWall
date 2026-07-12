#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "请使用 root 运行: sudo $0" >&2
  exit 1
fi

source_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
build_dir="${BUILD_DIR:-${source_dir}/build-release}"
start_service=1

if [[ ${1:-} == "--no-start" ]]; then
  start_service=0
fi

for command_name in cmake ninja clang pkg-config; do
  if ! command -v "${command_name}" >/dev/null 2>&1; then
    echo "缺少构建工具: ${command_name}" >&2
    exit 1
  fi
done

if ! pkg-config --exists libbpf cpp-httplib libmaxminddb libcurl; then
  echo "缺少 libbpf、cpp-httplib、libmaxminddb 或 libcurl 开发包，请先按 README 安装依赖。" >&2
  exit 1
fi
if [[ ! -r /usr/include/nlohmann/json.hpp ]]; then
  echo "缺少 nlohmann-json3-dev。" >&2
  exit 1
fi

cmake -S "${source_dir}" -B "${build_dir}" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX=/usr
cmake --build "${build_dir}" --parallel
ctest --test-dir "${build_dir}" --output-on-failure
cmake --install "${build_dir}"

# CMake may report static assets as "Up-to-date" when reinstalling an existing
# tree. Copy and verify them explicitly so a successful install always means the
# served Web UI is byte-for-byte identical to this source checkout.
installed_web_dir="/usr/share/linux-filter/web"
install -d -m 0755 "${installed_web_dir}"
while IFS= read -r -d '' web_asset; do
  relative_asset="${web_asset#${source_dir}/web/}"
  installed_asset="${installed_web_dir}/${relative_asset}"
  install -d -m 0755 "$(dirname "${installed_asset}")"
  install -m 0644 "${web_asset}" "${installed_asset}"
  if ! cmp -s "${web_asset}" "${installed_asset}"; then
    echo "Web UI 部署校验失败: ${relative_asset}" >&2
    exit 1
  fi
done < <(find "${source_dir}/web" -type f -print0)
web_ui_sha256="$(sha256sum "${installed_web_dir}/index.html" | awk '{print $1}')"

install -d -m 0750 /etc/linux-filter
install -d -m 0750 /var/lib/linux-filter/geoip2
if [[ ! -e /etc/linux-filter/config.json ]]; then
  install -m 0640 "${source_dir}/config/config.json" /etc/linux-filter/config.json
fi
if [[ ! -e /etc/linux-filter/linux-filter.env ]]; then
  install -m 0640 "${source_dir}/config/linux-filter.env" /etc/linux-filter/linux-filter.env
fi

systemctl daemon-reload
if [[ ${start_service} -eq 1 ]]; then
  systemctl enable linux-filter.service
  systemctl restart linux-filter.service
  if ! systemctl is-active --quiet linux-filter.service; then
    systemctl status linux-filter.service --no-pager -l >&2 || true
    exit 1
  fi
  echo "Web UI 已强制部署并重启: http://127.0.0.1:8787"
  echo "Web UI index.html SHA256: ${web_ui_sha256}"
else
  echo "安装完成，Web UI index.html SHA256: ${web_ui_sha256}"
  echo "运行 systemctl enable --now linux-filter.service 启动。"
fi
