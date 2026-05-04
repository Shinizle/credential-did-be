package dto

// RequestOTPRequest is the request body for POST /api/v1/auth/request-otp
type RequestOTPRequest struct {
	Identifier string `json:"identifier" validate:"required"`
	// "email" or "phone"
	Channel string `json:"channel" validate:"required,oneof=email phone"`
}

// RequestOTPResponse is the response for a successful OTP request
type RequestOTPResponse struct {
	Message   string `json:"message"`
	Channel   string `json:"channel"`
	ExpiresIn int    `json:"expires_in"` // seconds
}

// VerifyOTPRequest is the request body for POST /api/v1/auth/verify-otp
type VerifyOTPRequest struct {
	Identifier string `json:"identifier" validate:"required"`
	Code       string `json:"code" validate:"required,len=6"`
}

// VerifyOTPResponse is the response for a successful OTP verification
type VerifyOTPResponse struct {
	AccessToken string  `json:"access_token"`
	TokenType   string  `json:"token_type"`
	ExpiresIn   int     `json:"expires_in"` // seconds
	User        UserDTO `json:"user"`
}

// UserDTO is the public user representation
type UserDTO struct {
	ID            string  `json:"id"`
	Email         *string `json:"email,omitempty"`
	Phone         *string `json:"phone,omitempty"`
	FullName      *string `json:"full_name,omitempty"`
	DID           *string `json:"did,omitempty"`
	EmailVerified bool    `json:"email_verified"`
	Role          string  `json:"role,omitempty"`
}

// RegisterRequest is the request body for POST /api/v1/auth/register
type RegisterRequest struct {
	Email           string `json:"email" validate:"required,email"`
	PINHash         string `json:"pin_hash" validate:"required,len=64"` // SHA-256 hex of PIN
	DID             string `json:"did" validate:"required"`
	DIDDocument     string `json:"did_document" validate:"required"`     // JSON string
	EncryptedBackup string `json:"encrypted_backup" validate:"required"` // identity backup encrypted by private key
}

// RegisterResponse is the response for a successful registration
type RegisterResponse struct {
	Message string `json:"message"`
	UserID  string `json:"user_id"`
	DID     string `json:"did"`
}

// VerifyEmailResponse is the response after clicking the email verification link
type VerifyEmailResponse struct {
	AccessToken string  `json:"access_token"`
	TokenType   string  `json:"token_type"`
	ExpiresIn   int     `json:"expires_in"`
	User        UserDTO `json:"user"`
}

// RegisterUserRequest is the request body for POST /api/v1/auth/register-user
type RegisterUserRequest struct {
	Phone              string `json:"phone" validate:"required"`
	FullName           string `json:"full_name" validate:"required"`
	NIK                string `json:"nik" validate:"required"`
	VerificationMethod string `json:"verification_method" validate:"required"`
}

// RegisterUserResponse is the response for a successful phone-based registration
type RegisterUserResponse struct {
	UserID  string `json:"user_id"`
	DID     string `json:"did"`
	Message string `json:"message"`
}

// GuardianInput is a guardian entry in CompleteRegistrationRequest
type GuardianInput struct {
	Identifier string `json:"identifier"`
	Name       string `json:"name"`
}

// CompleteRegistrationRequest is the request body for POST /api/v1/auth/complete-registration
type CompleteRegistrationRequest struct {
	PINHash         string          `json:"pin_hash" validate:"required"`
	DIDDocument     string          `json:"did_document" validate:"required"`
	EncryptedBackup string          `json:"encrypted_backup" validate:"required"`
	StorageProvider string          `json:"storage_provider"`
	Guardians       []GuardianInput `json:"guardians"`
}

// CompleteRegistrationResponse is the response for a successful registration completion
type CompleteRegistrationResponse struct {
	AccessToken string  `json:"access_token"`
	TokenType   string  `json:"token_type"`
	ExpiresIn   int     `json:"expires_in"`
	User        UserDTO `json:"user"`
}

// RegisterFullRequest is the request body for POST /api/v1/auth/register-full
// All registration data submitted in a single call — no intermediate API calls needed.
type RegisterFullRequest struct {
	// Step 1 — identity info
	Phone    string `json:"phone" validate:"required"`
	FullName string `json:"full_name" validate:"required"`
	NIK      string `json:"nik" validate:"required"`

	// Step 2 — PIN + DID
	PINHash         string `json:"pin_hash" validate:"required,len=64"`
	DIDDocument     string `json:"did_document" validate:"required"`
	EncryptedBackup string `json:"encrypted_backup" validate:"required"`

	// Step 3 — storage
	StorageProvider string `json:"storage_provider"`

	// Step 4 — guardians (optional)
	Guardians []GuardianInput `json:"guardians"`
}

// RecoverRequest is the request body for POST /api/v1/auth/recover
type RecoverRequest struct {
	Method  string `json:"method" validate:"required"`
	Payload string `json:"payload" validate:"required"`
}

// RecoverResponse is the response for a successful identity recovery
type RecoverResponse struct {
	AccessToken string  `json:"access_token"`
	TokenType   string  `json:"token_type"`
	ExpiresIn   int     `json:"expires_in"`
	User        UserDTO `json:"user"`
}

// OrgRegisterRequest for issuer/verifier registration
type OrgRegisterRequest struct {
	Email    string `json:"email" validate:"required,email"`
	Password string `json:"password" validate:"required,min=8"`
	OrgName  string `json:"org_name" validate:"required"`
	OrgType  string `json:"org_type" validate:"required"`
}

// OrgLoginRequest for issuer/verifier login
type OrgLoginRequest struct {
	Email    string `json:"email" validate:"required,email"`
	Password string `json:"password" validate:"required"`
}

// OrgLoginResponse is the response for a successful org login
type OrgLoginResponse struct {
	AccessToken string     `json:"access_token"`
	TokenType   string     `json:"token_type"`
	ExpiresIn   int        `json:"expires_in"`
	User        OrgUserDTO `json:"user"`
}

// OrgUserDTO is the public org user representation
type OrgUserDTO struct {
	ID      string  `json:"id"`
	Email   *string `json:"email,omitempty"`
	OrgName *string `json:"org_name,omitempty"`
	OrgDID  *string `json:"org_did,omitempty"`
	OrgType *string `json:"org_type,omitempty"`
	Role    string  `json:"role"`
}
