package remediator

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
)

// s3PublicAccessBlock enables the four S3 public-access-block flags on a
// bucket. Covers CIS AWS 2.1.5, HIPAA §164.308(a)(4)(ii)(B),
// NIST SC-28(2).
func (r *Remediator) s3PublicAccessBlock(ctx context.Context, req plugin.RemediateRequest, exec bool) (plugin.RemediateResponse, error) {
	bucket, err := stringParam(req.Params, "bucket")
	if err != nil {
		return plugin.RemediateResponse{Outcome: "failed", ErrorMessage: err.Error()}, nil
	}
	client := s3.NewFromConfig(r.cfg)

	before := map[string]any{
		"block_public_acls":       false,
		"ignore_public_acls":      false,
		"block_public_policy":     false,
		"restrict_public_buckets": false,
	}
	cur, err := client.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String(bucket)})
	if err == nil && cur.PublicAccessBlockConfiguration != nil {
		before = map[string]any{
			"block_public_acls":       aws.ToBool(cur.PublicAccessBlockConfiguration.BlockPublicAcls),
			"ignore_public_acls":      aws.ToBool(cur.PublicAccessBlockConfiguration.IgnorePublicAcls),
			"block_public_policy":     aws.ToBool(cur.PublicAccessBlockConfiguration.BlockPublicPolicy),
			"restrict_public_buckets": aws.ToBool(cur.PublicAccessBlockConfiguration.RestrictPublicBuckets),
		}
	}

	after := map[string]any{
		"block_public_acls":       true,
		"ignore_public_acls":      true,
		"block_public_policy":     true,
		"restrict_public_buckets": true,
	}
	step := plugin.RemediateStep{
		Resource:  "arn:aws:s3:::" + bucket,
		Operation: "PutPublicAccessBlock",
		Before:    before,
		After:     after,
	}

	if exec {
		_, err := client.PutPublicAccessBlock(ctx, &s3.PutPublicAccessBlockInput{
			Bucket: aws.String(bucket),
			PublicAccessBlockConfiguration: &types.PublicAccessBlockConfiguration{
				BlockPublicAcls:       aws.Bool(true),
				IgnorePublicAcls:      aws.Bool(true),
				BlockPublicPolicy:     aws.Bool(true),
				RestrictPublicBuckets: aws.Bool(true),
			},
		})
		if err != nil {
			return plugin.RemediateResponse{
				Outcome:      "failed",
				Steps:        []plugin.RemediateStep{step},
				ErrorMessage: err.Error(),
			}, nil
		}
	}

	return plugin.RemediateResponse{
		Outcome: outcome(exec),
		Steps:   []plugin.RemediateStep{step},
	}, nil
}
