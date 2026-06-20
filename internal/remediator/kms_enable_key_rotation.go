package remediator

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
)

// kmsEnableKeyRotation turns on annual key rotation for a customer-managed
// KMS key. Covers PCI DSS §3.6.4, NIST SC-12, HIPAA §164.312(a)(2)(iv).
//
// Params: key_id (string, required) — the KMS key id or ARN.
func (r *Remediator) kmsEnableKeyRotation(ctx context.Context, req plugin.RemediateRequest, exec bool) (plugin.RemediateResponse, error) {
	keyID, err := stringParam(req.Params, "key_id")
	if err != nil {
		return plugin.RemediateResponse{Outcome: "failed", ErrorMessage: err.Error()}, nil
	}
	client := kms.NewFromConfig(r.cfg)

	beforeEnabled := false
	if cur, gerr := client.GetKeyRotationStatus(ctx, &kms.GetKeyRotationStatusInput{KeyId: aws.String(keyID)}); gerr == nil {
		beforeEnabled = cur.KeyRotationEnabled
	}

	step := plugin.RemediateStep{
		Resource:  "kms-key/" + keyID,
		Operation: "EnableKeyRotation",
		Before:    map[string]any{"rotation_enabled": beforeEnabled},
		After:     map[string]any{"rotation_enabled": true},
	}

	if !exec {
		return plugin.RemediateResponse{Outcome: outcome(false), Steps: []plugin.RemediateStep{step}}, nil
	}

	if _, err := client.EnableKeyRotation(ctx, &kms.EnableKeyRotationInput{KeyId: aws.String(keyID)}); err != nil {
		return plugin.RemediateResponse{
			Outcome:      "failed",
			Steps:        []plugin.RemediateStep{step},
			ErrorMessage: err.Error(),
		}, nil
	}
	return plugin.RemediateResponse{Outcome: outcome(true), Steps: []plugin.RemediateStep{step}}, nil
}
