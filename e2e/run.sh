#!/usr/bin/env bash
# Runs the pipeline e2e on a dedicated kind cluster. Every kubectl call names the context
# explicitly; no other cluster is ever touched.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CLUSTER=zeroreads
CTX="kind-${CLUSTER}"
WORK="${ROOT}/.e2e"
SEED="${SEED:-11}"
COUNT="${COUNT:-3000}"
SERVICES=(checkout auth orders)
COLLECTOR_IMAGE=otel/opentelemetry-collector-contrib:0.161.0
KUBECONFIG_E2E="${WORK}/kubeconfig" # never touches ~/.kube/config
K="kubectl --kubeconfig ${KUBECONFIG_E2E} --context ${CTX}"
# shellcheck source=e2e/lib.sh
source "${ROOT}/e2e/lib.sh"
# Each run gets its own namespace and the collector reads only that namespace's pod logs, so log
# files left behind by earlier runs can never be counted again.
RUN_NS="zeroreads-gen-$(date +%s)"

log() { printf '[e2e] %s\n' "$*"; }

mkdir -p "${WORK}/out"

# REUSE=1 re-runs only the assertions against the stack and data of the previous run.
if [ "${REUSE:-0}" = "1" ]; then
  # shellcheck disable=SC1091
  source "${WORK}/last-run.env"
else

if ! kind get clusters | grep -qx "${CLUSTER}"; then
  log "creating kind cluster ${CLUSTER}"
  cat > "${WORK}/kind.yaml" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
    extraMounts:
      - hostPath: ${WORK}
        containerPath: /e2e
EOF
  kind create cluster --name "${CLUSTER}" --config "${WORK}/kind.yaml" --kubeconfig "${KUBECONFIG_E2E}" --wait 120s
fi
kind export kubeconfig --name "${CLUSTER}" --kubeconfig "${KUBECONFIG_E2E}" >/dev/null 2>&1

log "building loggen image"
( cd "${ROOT}" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "${WORK}/loggen" ./cmd/loggen )
cat > "${WORK}/Dockerfile" <<'EOF'
FROM scratch
COPY loggen /loggen
ENTRYPOINT ["/loggen"]
EOF
docker build -q -t zeroreads/loggen:e2e "${WORK}" >/dev/null
kind load docker-image --name "${CLUSTER}" zeroreads/loggen:e2e >/dev/null
log "building zeroreads image"
docker build -q -t zeroreads/zeroreads:e2e "${ROOT}" >/dev/null
kind load docker-image --name "${CLUSTER}" zeroreads/zeroreads:e2e >/dev/null
# The multi-platform collector image fails "kind load" (ctr digest not found); the node pulls it.

log "resetting previous run"
for ns in $(${K} get ns -o name | grep '^namespace/zeroreads-gen' || true); do ${K} delete "${ns}" --wait=true >/dev/null; done
${K} delete daemonset collector -n zeroreads-system --ignore-not-found --wait=true >/dev/null
${K} wait --for=delete pod -l app=collector -n zeroreads-system --timeout=60s >/dev/null 2>&1 || true
rm -f "${WORK}/out/"*.json

# The node pulls each image on its first start, so every wait below allows for a slow registry.
log "deploying loki"
${K} apply -f "${ROOT}/e2e/k8s/collector.yaml" >/dev/null # creates the namespace
${K} apply -f "${ROOT}/e2e/k8s/loki.yaml" >/dev/null
${K} rollout restart deployment/loki -n zeroreads-system >/dev/null
${K} rollout status deployment/loki -n zeroreads-system --timeout=900s >/dev/null

log "deploying grafana"
${K} apply -f "${ROOT}/e2e/k8s/grafana.yaml" >/dev/null
${K} rollout restart deployment/grafana -n zeroreads-system >/dev/null
${K} rollout status deployment/grafana -n zeroreads-system --timeout=900s >/dev/null

log "deploying opensearch"
${K} apply -f "${ROOT}/e2e/k8s/opensearch.yaml" >/dev/null
# A fresh cluster every run: audit indices and scale data from earlier runs would otherwise pile up.
${K} rollout restart deployment/opensearch deployment/opensearch-dashboards -n zeroreads-system >/dev/null
${K} rollout status deployment/opensearch -n zeroreads-system --timeout=900s >/dev/null
${K} rollout status deployment/opensearch-dashboards -n zeroreads-system --timeout=900s >/dev/null

log "deploying vector and fluent bit"
${K} -n zeroreads-system create configmap vector-config --from-file=vector.yaml="${ROOT}/e2e/runtimes/vector.yaml" --dry-run=client -o yaml | ${K} apply -f - >/dev/null
${K} -n zeroreads-system create configmap fluent-bit-config --from-file=fluent-bit.yaml="${ROOT}/e2e/runtimes/fluent-bit.yaml" --dry-run=client -o yaml | ${K} apply -f - >/dev/null
${K} apply -f "${ROOT}/e2e/k8s/vector.yaml" -f "${ROOT}/e2e/k8s/fluent-bit.yaml" >/dev/null
${K} rollout restart daemonset/vector daemonset/fluent-bit -n zeroreads-system >/dev/null
${K} rollout status daemonset/vector -n zeroreads-system --timeout=900s >/dev/null
${K} rollout status daemonset/fluent-bit -n zeroreads-system --timeout=900s >/dev/null

log "deploying collector"
# Only the current Loki pod's logs: kubelet keeps earlier pods' log files, and their query-log
# lines would otherwise be re-shipped as usage evidence from a previous run.
LOKI_POD=$(${K} get pods -n zeroreads-system -l app=loki --sort-by=.metadata.creationTimestamp -o jsonpath='{.items[-1:].metadata.name}')
( cd "${ROOT}" && go run ./e2e/render "${RUN_NS}" "${LOKI_POD}" ) > "${WORK}/config.yaml"
docker run --rm -v "${WORK}:/cfg" "${COLLECTOR_IMAGE}" validate --config=/cfg/config.yaml
${K} apply -f "${ROOT}/e2e/k8s/collector.yaml" >/dev/null
${K} create namespace "${RUN_NS}" >/dev/null
${K} create configmap collector-config -n zeroreads-system --from-file=config.yaml="${WORK}/config.yaml" \
  --dry-run=client -o yaml | ${K} apply -f - >/dev/null
${K} rollout restart daemonset/collector -n zeroreads-system >/dev/null
${K} rollout status daemonset/collector -n zeroreads-system --timeout=900s >/dev/null

log "running generators (seed=${SEED}, count=${COUNT} per service)"
for s in "${SERVICES[@]}"; do
  cat <<EOF | ${K} apply -f - >/dev/null
apiVersion: batch/v1
kind: Job
metadata:
  name: gen-${s}
  namespace: ${RUN_NS}
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: ${s}
          image: zeroreads/loggen:e2e
          imagePullPolicy: Never
          args: ["--service=${s}", "--seed=${SEED}", "--count=${COUNT}", "--rate=2000"]
EOF
done
for s in "${SERVICES[@]}"; do
  ${K} wait --for=condition=complete "job/gen-${s}" -n "${RUN_NS}" --timeout=120s >/dev/null
done

want=$(( COUNT * ${#SERVICES[@]} ))
log "waiting for ${want} records in the collector output"
for _ in $(seq 1 60); do
  got=$(python3 - "${WORK}/out/logs.json" <<'EOF'
import json,sys
n=0
try:
    for line in open(sys.argv[1]):
        d=json.loads(line)
        for rl in d.get("resourceLogs",[]):
            for sl in rl.get("scopeLogs",[]):
                n+=len(sl.get("logRecords",[]))
except FileNotFoundError:
    pass
print(n)
EOF
)
  [ "${got}" -ge "${want}" ] && break
  sleep 2
done
log "collector wrote ${got} records"
sleep 3 # let the metrics file flush the last payloads

printf 'SEED=%s\nCOUNT=%s\nRUN_NS=%s\n' "${SEED}" "${COUNT}" "${RUN_NS}" > "${WORK}/last-run.env"
fi

log "port-forwarding loki, grafana, opensearch and dashboards"
# Each port-forward restarts when it drops (a busy node can reset them), and every service must answer
# before the assertions start, so a slow start fails here, with its name, instead of as test failures.
trap stop_forwards EXIT
forward zeroreads-system loki 13100:3100
forward zeroreads-system grafana 13000:3000
forward zeroreads-system opensearch 19200:9200
forward zeroreads-system opensearch-dashboards 15601:5601
wait_for() { # name, seconds, curl arguments
  local name=$1 secs=$2; shift 2
  for _ in $(seq 1 "${secs}"); do curl -sf "$@" >/dev/null 2>&1 && return 0; sleep 1; done
  log "${name} did not answer within ${secs}s"; exit 1
}
wait_for loki 120 localhost:13100/ready
wait_for grafana 120 localhost:13000/api/health
wait_for opensearch 300 -k -u 'admin:E2e-only-Passw0rd!' https://localhost:19200/
wait_for dashboards 300 -u 'admin:E2e-only-Passw0rd!' localhost:15601/api/status

log "running assertions"
( cd "${ROOT}" && E2E_OUT="${WORK}/out" E2E_SEED="${SEED}" E2E_COUNT="${COUNT}" LOKI_URL="http://localhost:13100" GRAFANA_URL="http://localhost:13000" OPENSEARCH_URL="https://localhost:19200" DASHBOARDS_URL="http://localhost:15601" OPENSEARCH_PASSWORD='E2e-only-Passw0rd!' E2E_WORK="${WORK}" E2E_NS="${RUN_NS}" \
  go test -tags e2e ./e2e/ -count=1 -v -timeout 100m ${E2E_RUN:+-run "${E2E_RUN}"} ) # about 30 minutes on an idle machine; each suite bounds its own time
