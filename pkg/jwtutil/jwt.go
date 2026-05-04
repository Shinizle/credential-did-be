package jwtutil

import (
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Claims is the custom JWT claims struct.
type Claims struct {
	UserID string  `json:"user_id"`
	Email  string  `json:"email"`
	Phone  *string `json:"phone,omitempty"`
	Role   string  `json:"role"` // "user", "issuer", "verifier"
	jwt.RegisteredClaims
}

// GenerateToken creates a signed JWT string for the given user details.
func GenerateToken(userID, email, secret string, expiryHours int) (string, error) {
	return GenerateTokenWithRole(userID, email, nil, "user", secret, expiryHours)
}

// GenerateTokenWithPhone creates a signed JWT string including an optional phone field.
// Kept for backward compatibility — calls GenerateTokenWithRole with role="user".
func GenerateTokenWithPhone(userID, email string, phone *string, secret string, expiryHours int) (string, error) {
	return GenerateTokenWithRole(userID, email, phone, "user", secret, expiryHours)
}

// GenerateTokenWithRole creates a JWT with role included.
func GenerateTokenWithRole(userID, email string, phone *string, role, secret string, expiryHours int) (string, error) {
	claims := Claims{
		UserID: userID,
		Email:  email,
		Phone:  phone,
		Role:   role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Duration(expiryHours) * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(secret))
}

// ParseToken validates and parses a JWT string, returning the embedded claims.
func ParseToken(tokenStr, secret string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return []byte(secret), nil
	})
	if err != nil {
		return nil, err
	}

	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, errors.New("invalid token")
	}

	return claims, nil
}
