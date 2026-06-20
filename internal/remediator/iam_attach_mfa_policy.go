package remediator

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"

	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
)

// iamAttachMFAPolicy attaches the AWS-managed
// `IAMUserChangePassword`-and-MFA-enforcement policy
// "EnforceMFA-Concord" to a target IAM user, blocking access from
// principals without MFA tokens. The policy itself is created
// idempotently from a known JSON body so dry-runs are deterministic.
//
// Params: user (string, required) — the IAM username.
func (r *Remediator) iamAttachMFAPolicy(ctx context.Context, req plugin.RemediateRequest, exec bool) (plugin.RemediateResponse, error) {
	username, err := stringParam(req.Params, "user")
	if err != nil {
		return plugin.RemediateResponse{Outcome: "failed", ErrorMessage: err.Error()}, nil
	}
	client := iam.NewFromConfig(r.cfg)
	const policyName = "EnforceMFA-Concord"
	const policyDoc = `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyAllExceptListedIfNoMFA",
      "Effect": "Deny",
      "NotAction": [
        "iam:CreateVirtualMFADevice",
        "iam:EnableMFADevice",
        "iam:GetUser",
        "iam:ListMFADevices",
        "iam:ListVirtualMFADevices",
        "iam:ResyncMFADevice",
        "sts:GetSessionToken"
      ],
      "Resource": "*",
      "Condition": {
        "BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}
      }
    }
  ]
}`

	beforeAttached := false
	if exec || true { // always probe — needed for both dry-run and execute paths
		list, lerr := client.ListAttachedUserPolicies(ctx, &iam.ListAttachedUserPoliciesInput{UserName: aws.String(username)})
		if lerr == nil {
			for _, p := range list.AttachedPolicies {
				if aws.ToString(p.PolicyName) == policyName {
					beforeAttached = true
					break
				}
			}
		}
	}

	step := plugin.RemediateStep{
		Resource:  "iam-user/" + username,
		Operation: "AttachUserPolicy",
		Before:    map[string]any{"enforce_mfa_policy_attached": beforeAttached},
		After:     map[string]any{"enforce_mfa_policy_attached": true},
	}

	if !exec {
		return plugin.RemediateResponse{Outcome: outcome(false), Steps: []plugin.RemediateStep{step}}, nil
	}

	// Step 1: create the managed policy if it doesn't exist.
	var policyARN string
	created, perr := client.CreatePolicy(ctx, &iam.CreatePolicyInput{
		PolicyName:     aws.String(policyName),
		PolicyDocument: aws.String(policyDoc),
		Description:    aws.String("Concord-managed: denies actions when MFA not present."),
	})
	if perr == nil {
		policyARN = aws.ToString(created.Policy.Arn)
	} else {
		// Best-effort lookup if the policy already exists.
		identity, ierr := client.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(username)})
		if ierr != nil {
			return plugin.RemediateResponse{Outcome: "failed", Steps: []plugin.RemediateStep{step}, ErrorMessage: perr.Error()}, nil
		}
		accountID := extractAccountID(aws.ToString(identity.User.Arn))
		policyARN = "arn:aws:iam::" + accountID + ":policy/" + policyName
	}

	// Step 2: attach to user.
	if _, aerr := client.AttachUserPolicy(ctx, &iam.AttachUserPolicyInput{
		UserName:  aws.String(username),
		PolicyArn: aws.String(policyARN),
	}); aerr != nil {
		return plugin.RemediateResponse{Outcome: "failed", Steps: []plugin.RemediateStep{step}, ErrorMessage: aerr.Error()}, nil
	}

	return plugin.RemediateResponse{Outcome: outcome(true), Steps: []plugin.RemediateStep{step}}, nil
}

func extractAccountID(arn string) string {
	// arn:aws:iam::123456789012:user/...
	parts := []rune(arn)
	colonCount := 0
	start, end := 0, 0
	for i, ch := range parts {
		if ch == ':' {
			colonCount++
			if colonCount == 4 {
				start = i + 1
			}
			if colonCount == 5 {
				end = i
				break
			}
		}
	}
	if end <= start {
		return ""
	}
	return string(parts[start:end])
}
