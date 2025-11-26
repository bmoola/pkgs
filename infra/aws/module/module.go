package module

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/bmoola/pkgs/common/registration"
	"github.com/bmoola/pkgs/infra/aws/internal/auth"
	"github.com/bmoola/pkgs/infra/aws/internal/clients/cognito"
	"github.com/bmoola/pkgs/infra/aws/internal/clients/secretsmanager"
	c "github.com/bmoola/pkgs/infra/aws/services/cognito"
	"go.uber.org/fx"
)

const COGNITO_KEY = "dev/aws/cognito"

func AddCognitoConfigRegistration(c *cognito.CognitoConfig) registration.Registration{
	return registration.Registration{
		Key: COGNITO_KEY,
		Target: c,
	}
}

var AwsModule = Module()
var AwsLoaderModule = fx.Invoke(AwsConfigLoader)

func Module() fx.Option{
	return fx.Module(
		"aws",
		fx.Provide(
			auth.NewAuth,
			auth.NewAuthConfigProvider,
			cognito.NewCognitoClient,
			c.NewCognitoService,
			fx.Annotate(cognito.NewCognitoProviderClient, fx.As(new(cognito.CognitoProvider))),
			cognito.NewCognitoConfig,
			fx.Annotate(secretsmanager.NewSecretProviderClient, fx.As(new(secretsmanager.SecretClientProvider))),
			secretsmanager.NewSecretClient,
			fx.Annotate(
				AddCognitoConfigRegistration,
				fx.ResultTags(`group:"configregistrations"`),
			),
		),
	)
}

type Params struct{
	fx.In

	LC fx.Lifecycle
	registrations []registration.Registration `group:"configregistrations"`
	secretClient secretsmanager.SecretClient
}

func AwsConfigLoader(p Params){
	p.LC.Append(
		fx.Hook{
			OnStart: func(ctx context.Context) error {
				for _, i := range p.registrations{
					r, err := p.secretClient.Get(ctx, i.Key)
					if err != nil{
						return fmt.Errorf("error reading configuration for key %s: %w", i.Key, err)
					}

					var configs map[string]string
					err = json.Unmarshal([]byte(*r), &configs)
					if err != nil{
						return fmt.Errorf("error unmarshalling config to map for key %s: %w", i.Key, err)
					}

					err = json.Unmarshal([]byte(configs[i.Key]), i.Target)
					if err != nil{
						return fmt.Errorf("error unmarshalling config to target for key %s: %w", i.Key, err)
					}
					
					if v, ok := i.Target.(interface{Validate() error}); ok{
						if err := v.Validate(); err != nil{
							return err
						}
					}
				}

				return nil
			},
		},
	)
}