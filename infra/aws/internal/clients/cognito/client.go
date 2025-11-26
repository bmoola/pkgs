package cognito

import (
	"context"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"

	models "github.com/bmoola/pkgs/infra/aws/models/cognito"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
	"github.com/golang-jwt/jwt/v5"
)

type CognitoProvider interface{
	AdminCreateUser(context.Context, *cognitoidentityprovider.AdminCreateUserInput) (*cognitoidentityprovider.AdminCreateUserOutput, error)
	AdminSetUserPassword(context.Context, *cognitoidentityprovider.AdminSetUserPasswordInput) (*cognitoidentityprovider.AdminSetUserMFAPreferenceOutput, error)
	AdminAddUserToGroup(context.Context, *cognitoidentityprovider.AdminAddUserToGroupInput) (*cognitoidentityprovider.AdminAddUserToGroupOutput, error)
	AdminGetUser(context.Context, *cognitoidentityprovider.AdminGetUserInput) (*cognitoidentityprovider.AdminGetUserOutput, error)
	InitiateAuth(context.Context, *cognitoidentityprovider.InitiateAuthInput)(*cognitoidentityprovider.InitiateAuthOutput, error)
}

func NewCognitoProviderClient(a aws.Config) *cognitoidentityprovider.Client{
	return cognitoidentityprovider.NewFromConfig(a)
}

type CognitoClient struct{
	client CognitoProvider
	cfg *CognitoConfig
}

func NewCognitoClient(client CognitoProvider, cfg *CognitoConfig) *CognitoClient{
	return &CognitoClient{
		client: client,
		cfg: cfg,
	}
}

func (c *CognitoClient) CreateUser(ctx context.Context, request *models.CreateUserInput) (*models.GetUserOutput, error) {
	input := &cognitoidentityprovider.AdminCreateUserInput{
		UserPoolId: aws.String(c.cfg.UserPoolID),
		Username:   aws.String(request.Username),
		UserAttributes: []types.AttributeType{
			{Name: aws.String("email"), Value: aws.String(request.Email)},
			{Name: aws.String("email_verified"), Value: aws.String("true")},
		},
		MessageAction: types.MessageActionTypeSuppress,
	}

	_, err := c.client.AdminCreateUser(ctx, input)
	if err != nil {
		return nil, fmt.Errorf("error occured while creating the user with username %s: %w", request.Username, err)
	}

	_, err = c.client.AdminSetUserPassword(ctx, &cognitoidentityprovider.AdminSetUserPasswordInput{
		Username:   aws.String(request.Username),
		Password:   aws.String(request.Password),
		UserPoolId: aws.String(c.cfg.UserPoolID),
		Permanent:  true,
	})

	if err != nil {
		return nil, fmt.Errorf("error occured while setting the password for the user with username %s: %w", request.Username, err)
	}

	_, err = c.client.AdminAddUserToGroup(ctx, &cognitoidentityprovider.AdminAddUserToGroupInput{
		GroupName:  aws.String(request.Group.String()),
		UserPoolId: aws.String(c.cfg.UserPoolID),
		Username:   aws.String(request.Username),
	})

	if err != nil {
		return nil, fmt.Errorf("error occured while adding the user with username to the group %s: %w", request.Username, err)
	}

	getUserRequest := &models.GetUserInput{
		Username: request.Username,
	}

	output, err := c.GetUser(ctx, getUserRequest)
	if err != nil {
		return nil, fmt.Errorf("error getting user after creation with username to the group %s: %w", request.Username, err)
	}

	return output, nil
}

func (c *CognitoClient) GetUser(ctx context.Context, request *models.GetUserInput) (*models.GetUserOutput, error) {
	input := &cognitoidentityprovider.AdminGetUserInput{
		UserPoolId: aws.String(c.cfg.UserPoolID),
		Username:   aws.String(request.Username),
	}

	output, err := c.client.AdminGetUser(ctx, input)
	if err != nil {
		return nil, fmt.Errorf("error occured while getting the user with username to the group %s: %w", request.Username, err)
	}

	return &models.GetUserOutput{
		User: models.User{
			Username:         request.Username,
			Enabled:          output.Enabled,
			CreateDate:       *output.UserCreateDate,
			LastModifiedDate: *output.UserLastModifiedDate,
			Status:           string(output.UserStatus),
		}}, nil
}

func (c *CognitoClient) GetToken(ctx context.Context, request *models.GetTokenInput) (*models.GetTokenOutput, error) {
	secretHash := computeSecretHash(c.cfg.ClientID, c.cfg.ClientHash, request.Username)

	output, err := c.client.InitiateAuth(ctx, &cognitoidentityprovider.InitiateAuthInput{
		ClientId: &c.cfg.ClientID,
		AuthFlow: "USER_PASSWORD_AUTH",
		AuthParameters: map[string]string{
			"USERNAME":    request.Username,
			"PASSWORD":    request.Password,
			"SECRET_HASH": secretHash,
		},
	})

	if err != nil {
		return nil, fmt.Errorf("error generating authentication token for the user with username %s: %w", request.Username, err)
	}

	return &models.GetTokenOutput{
		Username:     request.Password,
		RefreshToken: output.AuthenticationResult.RefreshToken,
		AccessToken:  output.AuthenticationResult.AccessToken,
		ExpiresIn:    output.AuthenticationResult.ExpiresIn,
		IdToken:      output.AuthenticationResult.IdToken,
	}, nil
}

func (c *CognitoClient) ValidateToken(ctx context.Context, request *models.ValidateTokenInput, region string) (*models.ValidateTokenOutput, error) {
	jwks, err := getCognitoJWKs(ctx, c.cfg.UserPoolID, region)
	if err != nil {
		return nil, fmt.Errorf("error generating authentication token for the user with username %s: %w", request.Username, err)
	}

	keyFunc := func(token *jwt.Token) (any, error) {
		kid, ok := token.Header["kid"].(string)
		if !ok {
			return nil, errors.New("missing kid in header")
		}
		pubKey, err := getPublicKey(jwks, kid)
		if err != nil {
			return nil, err
		}
		return pubKey, nil
	}

	token, err := jwt.Parse(request.Token, keyFunc)
	if err != nil {
		return nil, fmt.Errorf("invalid token: %w", err)
	}

	if !token.Valid {
		return nil, errors.New("invalid signature or claims")
	}

	claims := token.Claims.(jwt.MapClaims)
	issuer := fmt.Sprintf("https://cognito-idp.%s.amazonaws.com/%s", region, c.cfg.UserPoolID)

	if claims["iss"] != issuer {
		return nil, fmt.Errorf("invalid issuer: %v", claims["iss"])
	}

	if !token.Valid {
		return nil, errors.New("expired or invalid token")
	}

	return &models.ValidateTokenOutput{
		Token: token,
	}, nil
}

func computeSecretHash(clientID, clientSecret, username string) string {
	mac := hmac.New(sha256.New, []byte(clientSecret))
	mac.Write([]byte(username + clientID))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func getCognitoJWKs(ctx context.Context, userPoolId, region string) (*models.JWKs, error) {
	url := fmt.Sprintf("https://cognito-idp.%s.amazonaws.com/%s/.well-known/jwks.json", region, userPoolId)
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	var jwks models.JWKs
	if err := json.Unmarshal(body, &jwks); err != nil {
		return nil, err
	}
	return &jwks, nil
}

func getPublicKey(jwks *models.JWKs, kid string) (*rsa.PublicKey, error) {
	for _, key := range jwks.Keys {
		if key.Kid == kid {
			return convertToPEM(key.N, key.E)
		}
	}
	return nil, errors.New("no matching key found for given kid")
}

func convertToPEM(nB64, eB64 string) (*rsa.PublicKey, error) {
	nb, err := base64.RawURLEncoding.DecodeString(nB64)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 for n: %w", err)
	}
	eb, err := base64.RawURLEncoding.DecodeString(eB64)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 for e: %w", err)
	}

	eInt := 0
	for _, b := range eb {
		eInt = eInt<<8 + int(b)
	}

	pub := &rsa.PublicKey{
		N: new(big.Int).SetBytes(nb),
		E: eInt,
	}
	return pub, nil
}