#!/usr/bin/env bash
set -euo pipefail

DEPLOY_ID="${1:-your-deployment-id}"
PROFILE="${AWS_PROFILE_NAME:-your-profile}"
REGION="${AWS_REGION:-ap-south-1}"

echo "Fetching preview deployment env vars for ${DEPLOY_ID} (${REGION}, profile=${PROFILE})..."
ENV_JSON="$(aws amplifygen3 deployment get -e preview --id "${DEPLOY_ID}" --profile "${PROFILE}" --region "${REGION}" --output json)"

PARSED="$(python3 -c '
import json, sys

d = json.loads(sys.stdin.read())
ev = d.get("EnvironmentVariables") or d.get("deployment", {}).get("EnvironmentVariables") or []

mapping = {}
if isinstance(ev, dict):
    mapping = {str(k): str(v) for k, v in ev.items()}
elif isinstance(ev, list):
    for item in ev:
        if isinstance(item, dict):
            k = item.get("Name") or item.get("name") or item.get("Key") or item.get("key")
            v = item.get("Value") if "Value" in item else item.get("value")
            if k is not None and v is not None:
                mapping[str(k)] = str(v)

url = mapping.get("AMPLIFY_BACKEND_URL", "")
key = mapping.get("AMPLIFY_BACKEND_PUBLISHABLE_KEY", "")
if not url or not key:
    print("MISSING_KEYS=" + ",".join(sorted(mapping.keys())), file=sys.stderr)
    print("TOP_KEYS=" + ",".join(sorted(d.keys())), file=sys.stderr)
    sys.exit(2)
print(url)
print(key)
' <<< "${ENV_JSON}")"

AMPLIFY_BACKEND_URL="$(sed -n '1p' <<< "${PARSED}")"
AMPLIFY_BACKEND_PUBLISHABLE_KEY="$(sed -n '2p' <<< "${PARSED}")"

export AMPLIFY_BACKEND_URL AMPLIFY_BACKEND_PUBLISHABLE_KEY
export TEST_PASSWORD="$(openssl rand -base64 18)"

echo "Running negative RLS tests against ${AMPLIFY_BACKEND_URL} ..."
node scripts/test-rls.mjs
