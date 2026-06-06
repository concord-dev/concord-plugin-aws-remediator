# concord-plugin-aws-remediator

A Concord [Remediator](https://github.com/concord-dev/concord) plugin that
performs three high-leverage AWS state changes a failing finding may need:

| Action                            | Covers                                              |
|-----------------------------------|-----------------------------------------------------|
| `s3.enable_public_access_block`   | CIS AWS 2.1.5, HIPAA §164.308(a)(4)(ii)(B), NIST SC-28(2) |
| `iam.attach_mfa_policy`           | IA-2, SOC 2 CC6.1, HIPAA §164.312(d)                |
| `kms.enable_key_rotation`         | NIST SC-12, PCI DSS §3.6.4, HIPAA §164.312(a)(2)(iv) |

## Install

```
make build
mkdir -p ~/.concord/plugins/aws-remediator/v0.1.0
cp bin/concord-plugin-aws-remediator ~/.concord/plugins/aws-remediator/v0.1.0/
```

## Use

The plugin runs locally under the CLI; credentials come from the standard
AWS SDK chain. The CLI orchestrates dry-run → operator confirmation → execute:

```
concord remediate FIND-abc \
    --plugin aws --action s3.enable_public_access_block \
    --dry-run --params '{"bucket":"prod-data"}'

concord remediate FIND-abc \
    --plugin aws --action s3.enable_public_access_block \
    --execute --reason "Q3 audit close-out" \
    --params '{"bucket":"prod-data"}'
```

The Concord platform signs every successful or failed attempt with the
org's ed25519 receipt key — auditors can verify the chain offline
without trusting the API server (see
[Φ-12 receipts](https://github.com/concord-dev/concord-platform#remediation-receipts)).
