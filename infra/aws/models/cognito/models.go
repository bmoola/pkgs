package internal

import (
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Group int

const (
	Unknown Group = iota
	Admin
	Viewer
)

func (g Group) String() string {
	switch g {
	case Admin:
		return "Admin"
	case Viewer:
		return "Viewer"
	default:
		return "Unknown"
	}
}

type CreateUserInput struct {
	Name          string
	Username      string
	Password      string
	Email         string
	EmailVerified bool
	Group         Group
}

type CreateUserOutput struct {
	User User
}

type GetUserInput struct {
	Username string
}

type GetUserOutput struct {
	User User
}

type GetTokenInput struct {
	Username string
	Password string
}

type GetTokenOutput struct {
	Username     string
	RefreshToken *string
	AccessToken  *string
	ExpiresIn    int32
	IdToken      *string
}

type ValidateTokenInput struct {
	Token string
	Username string
}

type ValidateTokenOutput struct {
	Token *jwt.Token
}

type User struct {
	Username         string
	Enabled          bool
	CreateDate       time.Time
	LastModifiedDate time.Time
	Status           string
}

type JWKs struct {
	Keys []JSONWebKey `json:"keys"`
}

type JSONWebKey struct {
	Kty string   `json:"kty"`
	Alg string   `json:"alg"`
	Use string   `json:"use"`
	Kid string   `json:"kid"`
	N   string   `json:"n"`
	E   string   `json:"e"`
	X5c []string `json:"x5c"`
}
