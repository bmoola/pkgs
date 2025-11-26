package cognito

import (
	"context"

	models "github.com/bmoola/pkgs/infra/aws/models/cognito"
)

type servicer interface{
	CreateUser(ctx context.Context, request *models.CreateUserInput) (*models.GetUserOutput, error)
	GetUser(ctx context.Context, request *models.GetUserInput) (*models.GetUserOutput, error)
	GetToken(ctx context.Context, request *models.GetTokenInput) (*models.GetTokenOutput, error)
	ValidateToken(ctx context.Context, request *models.ValidateTokenInput, region string) (*models.ValidateTokenOutput, error)
}

type Service struct{
	client servicer
}

func NewCognitoService(client servicer) Service{
	return Service{
		client: client,
	}
}

func (s Service) CreateUser(ctx context.Context, request *models.CreateUserInput) (*models.GetUserOutput, error){
	return s.client.CreateUser(ctx, request)
}

func (s Service) GetUser(ctx context.Context, request *models.GetUserInput) (*models.GetUserOutput, error){
	return s.client.GetUser(ctx, request)
}

func (s Service) GetToken(ctx context.Context, request *models.GetTokenInput) (*models.GetTokenOutput, error){
	return s.client.GetToken(ctx, request)
}

func (s Service) ValidateToken(ctx context.Context, request *models.ValidateTokenInput, region string) (*models.ValidateTokenOutput, error){
	return s.client.ValidateToken(ctx, request, region)
}