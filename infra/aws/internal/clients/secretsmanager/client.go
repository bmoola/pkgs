package secretsmanager

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

type SecretClientProvider interface{
	GetSecretValue(context.Context, *secretsmanager.GetSecretValueInput) (*secretsmanager.GetSecretValueOutput, error)
}

func NewSecretProviderClient(cfg aws.Config) *secretsmanager.Client{
	return secretsmanager.NewFromConfig(cfg)
}

type SecretClient struct{
	client SecretClientProvider
}

func NewSecretClient(client SecretClientProvider) SecretClient{
	return  SecretClient{
		client: client,
	}
}

func (s SecretClient) Get(ctx context.Context, key string) (*string, error){
	out, err := s.client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{
		SecretId: aws.String(key),
	})
	if err != nil {
		return nil, fmt.Errorf("get secret %q: %w", key, err)
	}

	if out.SecretString == nil {
		return nil, fmt.Errorf("secret %q has no SecretString", key)
	}

	return out.SecretString, nil
}
