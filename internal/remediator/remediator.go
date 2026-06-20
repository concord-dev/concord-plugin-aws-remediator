// Package remediator implements three Remediator actions against AWS APIs:
//
//	s3.enable_public_access_block — covers CIS AWS 2.1.5, HIPAA SC-28
//	iam.attach_mfa_policy         — covers IA-2, CC6.1
//	kms.enable_key_rotation       — covers SC-12, PCI 3.6
//
// The plugin reads AWS credentials from the standard SDK chain — the
// host (CLI) must export AWS_PROFILE / AWS_REGION / AWS_ACCESS_KEY_ID
// etc. before invoking the plugin. The plugin makes no assumptions
// about credential provenance.
package remediator

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
)

const (
	source  = "aws-remediator"
	version = "v0.1.0"

	actionS3PublicAccessBlock = "s3.enable_public_access_block"
	actionIAMAttachMFAPolicy  = "iam.attach_mfa_policy"
	actionKMSKeyRotation      = "kms.enable_key_rotation"
)

// Remediator performs AWS state-change actions on behalf of the host.
type Remediator struct {
	cfg aws.Config
}

// New returns a Remediator that issues AWS calls using cfg.
func New(cfg aws.Config) *Remediator {
	return &Remediator{cfg: cfg}
}

func (r *Remediator) Capabilities() plugin.RemediatorCapabilities {
	return plugin.RemediatorCapabilities{
		Source:  source,
		Version: version,
		Actions: []string{
			actionS3PublicAccessBlock,
			actionIAMAttachMFAPolicy,
			actionKMSKeyRotation,
		},
		RequiredEnv: []string{"AWS_REGION"},
		Permissions: plugin.Permissions{Network: []string{"*.amazonaws.com"}},
	}
}

func (r *Remediator) DryRun(ctx context.Context, req plugin.RemediateRequest) (plugin.RemediateResponse, error) {
	return r.run(ctx, req, false)
}

func (r *Remediator) Execute(ctx context.Context, req plugin.RemediateRequest) (plugin.RemediateResponse, error) {
	return r.run(ctx, req, true)
}

func (r *Remediator) run(ctx context.Context, req plugin.RemediateRequest, exec bool) (plugin.RemediateResponse, error) {
	switch req.Action {
	case actionS3PublicAccessBlock:
		return r.s3PublicAccessBlock(ctx, req, exec)
	case actionIAMAttachMFAPolicy:
		return r.iamAttachMFAPolicy(ctx, req, exec)
	case actionKMSKeyRotation:
		return r.kmsEnableKeyRotation(ctx, req, exec)
	}
	return plugin.RemediateResponse{
		Outcome:      "failed",
		ErrorMessage: fmt.Sprintf("unknown action %q", req.Action),
	}, nil
}

// outcome returns "executed" when exec is true and the action succeeded,
// or "would_execute" for a dry run.
func outcome(exec bool) string {
	if exec {
		return "executed"
	}
	return "would_execute"
}

// stringParam pulls a required string param or returns a typed error.
func stringParam(params map[string]any, key string) (string, error) {
	v, ok := params[key]
	if !ok {
		return "", fmt.Errorf("missing required param %q", key)
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return "", fmt.Errorf("param %q must be a non-empty string", key)
	}
	return s, nil
}

// silence unused import warnings when individual action files build without them
var (
	_ = s3.NewFromConfig
	_ = iam.NewFromConfig
	_ = kms.NewFromConfig
)
