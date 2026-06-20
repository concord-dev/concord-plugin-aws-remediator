// Command concord-plugin-aws-remediator serves the AWS remediator plugin.
//
// The plugin reads AWS credentials from the standard SDK chain — the
// host (CLI) must export AWS_PROFILE / AWS_REGION / AWS_ACCESS_KEY_ID
// etc. before invoking the plugin.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/aws/aws-sdk-go-v2/config"

	"github.com/concord-dev/concord-plugin-aws-remediator/internal/remediator"
	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
)

func main() {
	cfg, err := config.LoadDefaultConfig(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "aws-remediator: load AWS config: %v\n", err)
		os.Exit(2)
	}
	plugin.ServeRemediator(remediator.New(cfg))
}
