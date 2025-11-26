package cognito

import "fmt"

type CognitoConfig struct{
	UserPoolID string
	ClientID string
	ClientHash string
}

func NewCognitoConfig() *CognitoConfig{
	return &CognitoConfig{}
}

func (c *CognitoConfig)Validate() error{
	if c.UserPoolID == "" {
		return fmt.Errorf("userpoolid should not be null")
	}

	if c.ClientID == ""{
		return fmt.Errorf("clientid should not be null")
	}

	if c.ClientHash == ""{
		return fmt.Errorf("clienthash should not be null")
	}

	return nil
}