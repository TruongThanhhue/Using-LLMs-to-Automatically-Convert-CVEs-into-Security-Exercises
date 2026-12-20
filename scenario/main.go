package main

import (
	"fmt"

	"github.com/ctfer-io/chall-manager/sdk"
	"github.com/pulumi/pulumi-docker/sdk/v4/go/docker"
	"github.com/pulumi/pulumi-random/sdk/v4/go/random"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

func main() {
	sdk.Run(func(req *sdk.Request, resp *sdk.Response, opts ...pulumi.ResourceOption) error {
		labID := "lab_01"
		if val, ok := req.Config.Additional["lab_id"]; ok && val != "" {
			labID = val
		}

		host := "127.0.0.1"
		if val, ok := req.Config.Additional["public_host"]; ok && val != "" {
			host = val
		}

		// Token ngẫu nhiên 16 byte (32 ký tự hex), khác nhau cho mỗi instance
		tok, err := random.NewRandomId(req.Ctx, "session-token", &random.RandomIdArgs{
			ByteLength: pulumi.Int(16),
		}, opts...)
		if err != nil {
			return err
		}

		container, err := docker.NewContainer(req.Ctx, "cve2lab-instance", &docker.ContainerArgs{
			Image: pulumi.String("localhost:5000/cve2lab:v2"),
			Restart: pulumi.String("unless-stopped"),
			Envs: pulumi.StringArray{
				pulumi.Sprintf("SESSION_TOKEN=%s", tok.Hex),
				pulumi.Sprintf("LAB_ID=%s", labID),
			},
			Ports: docker.ContainerPortArray{
				&docker.ContainerPortArgs{
					Internal: pulumi.Int(5000),
				},
			},
		}, opts...)
		if err != nil {
			return err
		}

		resp.ConnectionInfo = pulumi.All(container.Ports, tok.Hex).ApplyT(
			func(args []interface{}) string {
				ports := args[0].([]docker.ContainerPort)
				token := args[1].(string)
				if len(ports) > 0 && ports[0].External != nil {
					return fmt.Sprintf("http://%s:%d/?token=%s", host, *ports[0].External, token)
				}
				return ""
			},
		).(pulumi.StringOutput)

		return nil
	})
}
