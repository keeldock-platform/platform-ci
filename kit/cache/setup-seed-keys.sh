#!/usr/bin/env bash
# Owner-run provisioning; never run from CI or from a source-bearing job.
set -euo pipefail
umask 077

if [[ $# != 2 || "$1" != --owner-provision || -n "${CI:-}" ]]; then
  printf '%s\n' 'Usage: setup-seed-keys.sh --owner-provision /absolute/new/key-directory' >&2
  exit 2
fi
seed_destination="$2"
if [[ "$seed_destination" != /* || -e "$seed_destination" || -L "$seed_destination" ]]; then
  printf '%s\n' 'SEED_KEY_DIRECTORY_REFUSED' >&2
  exit 2
fi
seed_parent="$(dirname "$seed_destination")"
if [[ ! -d "$seed_parent" || -L "$seed_parent" ]]; then
  printf '%s\n' 'SEED_KEY_PARENT_REFUSED' >&2
  exit 2
fi
for seed_tool in openssl ssh-keygen age-keygen gh; do
  command -v "$seed_tool" >/dev/null || exit 2
done

seed_pending="$(mktemp -d "$seed_parent/.seed-keys.XXXXXXXX")"
chmod 0700 "$seed_pending"
trap 'rm -rf -- "$seed_pending"' EXIT
ssh-keygen -q -t ed25519 -N '' -C seed-producer \
  -f "$seed_pending/signing" >/dev/null 2>&1
printf 'seed-producer %s\n' "$(cat "$seed_pending/signing.pub")" \
  > "$seed_pending/allowed-signers"
age-keygen -o "$seed_pending/identity.txt" 2>/dev/null
age-keygen -y "$seed_pending/identity.txt" > "$seed_pending/recipient.txt" 2>/dev/null
openssl rand -hex 32 > "$seed_pending/key-hmac.txt" 2>/dev/null
chmod 0600 "$seed_pending/"*

# These environments must already exist with the reviewed main-only branch policy.
seed_repository=keeldock-platform/platform-ci
gh secret set CORE_SEED_SIGNING_KEY --repo "$seed_repository" \
  --env core-seed-cache-produce < "$seed_pending/signing" >/dev/null 2>&1
gh secret set CORE_SEED_AGE_RECIPIENT --repo "$seed_repository" \
  --env core-seed-cache-produce < "$seed_pending/recipient.txt" >/dev/null 2>&1
gh secret set CORE_SEED_KEY_HMAC --repo "$seed_repository" \
  --env core-seed-cache-produce < "$seed_pending/key-hmac.txt" >/dev/null 2>&1
gh secret set CORE_SEED_AGE_IDENTITY --repo "$seed_repository" \
  --env core-seed-cache-restore < "$seed_pending/identity.txt" >/dev/null 2>&1
gh secret set CORE_SEED_KEY_HMAC --repo "$seed_repository" \
  --env core-seed-cache-restore < "$seed_pending/key-hmac.txt" >/dev/null 2>&1

# Retain owner-only material for the owner's encrypted recovery backup and admitted key pin.
# Failure can leave partially provisioned secrets: keep caching disabled and rotate the epoch.
mv -n "$seed_pending" "$seed_destination"
if [[ -e "$seed_pending" ]]; then exit 1; fi
trap - EXIT
printf '%s\n' 'SEED_KEYS_PROVISIONED_REVIEW_PUBLIC_PIN_AND_RECOVERY_BACKUP'
