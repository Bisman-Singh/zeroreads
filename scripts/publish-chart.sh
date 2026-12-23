#!/usr/bin/env bash
# Packages the Helm chart and pushes it to an OCI registry. A version that is already there is never
# replaced: the same chart is left as it is, another one is an error.
# usage: publish-chart.sh --check             package and lint only
#        publish-chart.sh oci://HOST/PATH     prints the pushed chart as HOST/PATH/zeroreads@sha256:...
# HELM_FLAGS holds extra flags for the registry, such as --plain-http for a local one.
set -euo pipefail
cd "$(dirname "$0")/.."
target=${1:?usage: publish-chart.sh --check | oci://HOST/PATH}
chart=charts/zeroreads
version=$(sed -n 's/^version: //p' "${chart}/Chart.yaml")
read -ra flags <<<"${HELM_FLAGS:-}"
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT

helm lint "${chart}" --set-string config=x --set-string rules=x >&2
helm package "${chart}" -d "${tmp}" >&2
[ "${target}" != --check ] || exit 0

mkdir "${tmp}/published" "${tmp}/new" "${tmp}/old"
package="${tmp}/zeroreads-${version}.tgz"
# Only the registry saying that the version is not there counts as not there.
if out=$(helm pull "${target}/zeroreads" --version "${version}" -d "${tmp}/published" ${flags[@]+"${flags[@]}"} 2>&1); then
  tar -xzf "${package}" -C "${tmp}/new"
  tar -xzf "${tmp}/published/zeroreads-${version}.tgz" -C "${tmp}/old"
  diff -r "${tmp}/old" "${tmp}/new" >&2 || { echo "chart ${version} is already published with other content" >&2; exit 1; }
  echo "chart ${version} is already published with this content" >&2
elif grep -qiE 'not found|name unknown|manifest unknown|denied' <<<"${out}"; then
  out=$(helm push "${package}" "${target}" ${flags[@]+"${flags[@]}"} 2>&1)
else
  echo "${out}" >&2; exit 1
fi
digest=$(grep -oE 'sha256:[0-9a-f]{64}' <<<"${out}" | head -1)
[ -n "${digest}" ] || { echo "no digest in: ${out}" >&2; exit 1; }
echo "${target#oci://}/zeroreads@${digest}"
