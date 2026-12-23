#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: bash scripts/delete-test-users.sh <email1> [email2 ...]"
  exit 1
fi

PROFILE="${AWS_PROFILE_NAME:-your-profile}"
REGION="${AWS_REGION:-ap-south-1}"
ENV_NAME="${AMPLIFY_ENV:-preview}"

for EMAIL in "$@"; do
  echo "Deleting ${EMAIL} from ${ENV_NAME}..."
  aws amplifygen3 backend user delete \
    --env "${ENV_NAME}" \
    --email "${EMAIL}" \
    --yes \
    --profile "${PROFILE}" \
    --region "${REGION}"
done
