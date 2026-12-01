# Confined diagnostic selection

Adapters use the one public parser and private-map reader in `kit/ci/diagnostic`.
They run after the existing verified source preparation through the existing
worker boundary. Diagnostic records use a distinct schema that full admission refuses.
