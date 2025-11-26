package auth

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
)

type Auth struct{}

func NewAuth() Auth{
	return Auth{}
}

func (a Auth) NewAuthConfig(ctx context.Context, region string) (aws.Config, error){
	if region == "" {
		return config.LoadDefaultConfig(ctx)
	}else{
		return config.LoadDefaultConfig(ctx, config.WithRegion(region))
	}
}

func NewAuthConfigProvider(a Auth) (aws.Config, error){
	ctx := context.Background()
	return a.NewAuthConfig(ctx, "us-east-2")
}
