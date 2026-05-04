package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-playground/validator/v10"

	"github.com/issuer-credential-app/backend/internal/middleware"
	"github.com/issuer-credential-app/backend/internal/modules/auth/dto"
	"github.com/issuer-credential-app/backend/internal/modules/auth/model"
	"github.com/issuer-credential-app/backend/internal/modules/auth/repository"
	"github.com/issuer-credential-app/backend/internal/modules/auth/service"
	"github.com/issuer-credential-app/backend/internal/response"
	"github.com/issuer-credential-app/backend/pkg/jwtutil"
)

// GuardianCreator is a function that creates a guardian record.
// This allows the auth handler to depend on the guardians module without a circular import.
type GuardianCreator func(ctx context.Context, userID, identifier string, name *string) error

// Handler handles HTTP requests for the auth module.
type Handler struct {
	logger          *slog.Logger
	otpSvc          service.OTPService
	emailSvc        service.EmailService
	userRepo        repository.UserRepository
	createGuardian  GuardianCreator
	jwtSecret       string
	jwtExpiry       int
	otpExpiry       int // minutes
	appURL          string
	validate        *validator.Validate
}

// NewHandler creates a new auth Handler.
func NewHandler(
	logger *slog.Logger,
	otpSvc service.OTPService,
	emailSvc service.EmailService,
	userRepo repository.UserRepository,
	jwtSecret string,
	jwtExpiry int,
	otpExpiry int,
	appURL string,
) *Handler {
	return &Handler{
		logger:    logger,
		otpSvc:    otpSvc,
		emailSvc:  emailSvc,
		userRepo:  userRepo,
		jwtSecret: jwtSecret,
		jwtExpiry: jwtExpiry,
		otpExpiry: otpExpiry,
		appURL:    appURL,
		validate:  validator.New(),
	}
}

// SetGuardianCreator injects a guardian creation function (used by CompleteRegistration).
func (h *Handler) SetGuardianCreator(fn GuardianCreator) {
	h.createGuardian = fn
}

// Register godoc
// @Summary      Register
// @Description  Register a new user with email, PIN hash, and DID identity
// @Tags         auth
// @Accept       json
// @Produce      json
// @Param        body  body      dto.RegisterRequest  true  "Registration data"
// @Success      201   {object}  response.SuccessResponse{data=dto.RegisterResponse}
// @Failure      400   {object}  response.ErrorResponse
// @Failure      409   {object}  response.ErrorResponse
// @Failure      422   {object}  response.ValidationErrorResponse
// @Failure      500   {object}  response.ErrorResponse
// @Router       /api/v1/auth/register [post]
func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	var req dto.RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if errs := h.validateRequest(&req); errs != nil {
		response.ValidationError(w, errs)
		return
	}

	// Check if email already exists
	existing, err := h.userRepo.FindByEmail(r.Context(), req.Email)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to check existing user", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "registration failed")
		return
	}
	if existing != nil {
		response.Error(w, http.StatusConflict, "email already registered")
		return
	}

	// Generate a secure email verification token
	verificationToken, err := generateSecureToken(32)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to generate verification token", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "registration failed")
		return
	}

	// Create the user
	user, err := h.userRepo.Register(
		r.Context(),
		req.Email,
		req.PINHash,
		req.DID,
		req.DIDDocument,
		req.EncryptedBackup,
		verificationToken,
	)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to register user",
			slog.String("email", req.Email),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "registration failed")
		return
	}

	// Send verification email
	verifyURL := fmt.Sprintf("%s/verify-email?token=%s", h.appURL, verificationToken)
	if err := h.emailSvc.SendVerificationEmail(r.Context(), req.Email, verifyURL); err != nil {
		h.logger.ErrorContext(r.Context(), "failed to send verification email",
			slog.String("email", req.Email),
			slog.Any("error", err),
		)
		// Don't fail registration if email sending fails — user can request resend
	}

	did := ""
	if user.DID != nil {
		did = *user.DID
	}

	response.Success(w, http.StatusCreated, dto.RegisterResponse{
		Message: "Registration successful. Please check your email to verify your account.",
		UserID:  user.ID,
		DID:     did,
	})
}

// RegisterUser godoc
// @Summary      Register User (phone-based)
// @Description  Register a new user with phone, full name, NIK, and verification method
// @Tags         auth
// @Accept       json
// @Produce      json
// @Param        body  body      dto.RegisterUserRequest  true  "User registration data"
// @Success      201   {object}  response.SuccessResponse{data=dto.RegisterUserResponse}
// @Failure      400   {object}  response.ErrorResponse
// @Failure      409   {object}  response.ErrorResponse
// @Failure      422   {object}  response.ValidationErrorResponse
// @Failure      500   {object}  response.ErrorResponse
// @Router       /api/v1/auth/register-user [post]
func (h *Handler) RegisterUser(w http.ResponseWriter, r *http.Request) {
	var req dto.RegisterUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if errs := h.validateRequest(&req); errs != nil {
		response.ValidationError(w, errs)
		return
	}

	// Check if phone already registered
	existing, err := h.userRepo.FindByPhone(r.Context(), req.Phone)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to check existing user by phone", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "registration failed")
		return
	}
	if existing != nil {
		response.Error(w, http.StatusConflict, "phone number already registered")
		return
	}

	user, err := h.userRepo.RegisterUser(r.Context(), req.Phone, req.FullName, req.NIK)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to register user",
			slog.String("phone", req.Phone),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "registration failed")
		return
	}

	did := ""
	if user.DID != nil {
		did = *user.DID
	}

	response.Success(w, http.StatusCreated, dto.RegisterUserResponse{
		UserID:  user.ID,
		DID:     did,
		Message: "User registered successfully. Please complete registration.",
	})
}

// CompleteRegistration godoc
// @Summary      Complete Registration
// @Description  Complete user registration by setting PIN, DID document, backup, and guardians
// @Tags         auth
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body  body      dto.CompleteRegistrationRequest  true  "Completion data"
// @Success      200   {object}  response.SuccessResponse{data=dto.CompleteRegistrationResponse}
// @Failure      400   {object}  response.ErrorResponse
// @Failure      401   {object}  response.ErrorResponse
// @Failure      422   {object}  response.ValidationErrorResponse
// @Failure      500   {object}  response.ErrorResponse
// @Router       /api/v1/auth/complete-registration [post]
func (h *Handler) CompleteRegistration(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req dto.CompleteRegistrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if errs := h.validateRequest(&req); errs != nil {
		response.ValidationError(w, errs)
		return
	}

	storageProvider := req.StorageProvider
	if storageProvider == "" {
		storageProvider = "device"
	}

	if err := h.userRepo.UpdateRegistration(
		r.Context(),
		claims.UserID,
		req.PINHash,
		req.DIDDocument,
		req.EncryptedBackup,
		storageProvider,
	); err != nil {
		h.logger.ErrorContext(r.Context(), "failed to complete registration",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to complete registration")
		return
	}

	// Create guardian records if provided
	if h.createGuardian != nil {
		for _, g := range req.Guardians {
			var name *string
			if g.Name != "" {
				name = &g.Name
			}
			if err := h.createGuardian(r.Context(), claims.UserID, g.Identifier, name); err != nil {
				h.logger.ErrorContext(r.Context(), "failed to create guardian",
					slog.String("user_id", claims.UserID),
					slog.String("identifier", g.Identifier),
					slog.Any("error", err),
				)
				// Non-fatal: continue
			}
		}
	}

	// Compute and store initial identity score
	score := computeInitialScore(storageProvider, len(req.Guardians))
	if err := h.userRepo.UpdateIdentityScore(r.Context(), claims.UserID, score); err != nil {
		h.logger.ErrorContext(r.Context(), "failed to update identity score",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
	}

	// Fetch updated user
	user, err := h.userRepo.FindByID(r.Context(), claims.UserID)
	if err != nil || user == nil {
		response.Error(w, http.StatusInternalServerError, "failed to fetch user after registration")
		return
	}

	emailStr := ""
	if user.Email != nil {
		emailStr = *user.Email
	}

	token, err := jwtutil.GenerateTokenWithPhone(user.ID, emailStr, user.Phone, h.jwtSecret, h.jwtExpiry)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to generate JWT", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	response.Success(w, http.StatusOK, dto.CompleteRegistrationResponse{
		AccessToken: token,
		TokenType:   "Bearer",
		ExpiresIn:   h.jwtExpiry * 3600,
		User: dto.UserDTO{
			ID:            user.ID,
			Email:         user.Email,
			Phone:         user.Phone,
			FullName:      user.FullName,
			DID:           user.DID,
			EmailVerified: user.EmailVerified,
		},
	})
}

// RegisterFull godoc
// @Summary      Full Registration (single call)
// @Description  Register a new user with all data in one atomic call — phone, name, NIK, PIN, DID, backup, storage, guardians
// @Tags         auth
// @Accept       json
// @Produce      json
// @Param        body  body      dto.RegisterFullRequest  true  "Full registration data"
// @Success      201   {object}  response.SuccessResponse{data=dto.CompleteRegistrationResponse}
// @Failure      400   {object}  response.ErrorResponse
// @Failure      409   {object}  response.ErrorResponse
// @Failure      422   {object}  response.ValidationErrorResponse
// @Failure      500   {object}  response.ErrorResponse
// @Router       /api/v1/auth/register-full [post]
func (h *Handler) RegisterFull(w http.ResponseWriter, r *http.Request) {
	var req dto.RegisterFullRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if errs := h.validateRequest(&req); errs != nil {
		response.ValidationError(w, errs)
		return
	}

	// Check phone not already registered
	existing, err := h.userRepo.FindByPhone(r.Context(), req.Phone)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to check existing user", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "registration failed")
		return
	}
	if existing != nil {
		response.Error(w, http.StatusConflict, "phone number already registered")
		return
	}

	storageProvider := req.StorageProvider
	if storageProvider == "" {
		storageProvider = "device"
	}

	// Create user with all fields in one shot
	user, err := h.userRepo.RegisterFull(
		r.Context(),
		req.Phone,
		req.FullName,
		req.NIK,
		req.PINHash,
		req.DIDDocument,
		req.EncryptedBackup,
		storageProvider,
	)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to register user",
			slog.String("phone", req.Phone),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "registration failed")
		return
	}

	// Create guardian records if provided
	if h.createGuardian != nil {
		for _, g := range req.Guardians {
			var name *string
			if g.Name != "" {
				name = &g.Name
			}
			if err := h.createGuardian(r.Context(), user.ID, g.Identifier, name); err != nil {
				h.logger.ErrorContext(r.Context(), "failed to create guardian",
					slog.String("user_id", user.ID),
					slog.String("identifier", g.Identifier),
					slog.Any("error", err),
				)
				// Non-fatal: continue
			}
		}
	}

	// Compute and store initial identity score
	score := computeInitialScore(storageProvider, len(req.Guardians))
	if err := h.userRepo.UpdateIdentityScore(r.Context(), user.ID, score); err != nil {
		h.logger.ErrorContext(r.Context(), "failed to update identity score",
			slog.String("user_id", user.ID),
			slog.Any("error", err),
		)
	}

	emailStr := ""
	if user.Email != nil {
		emailStr = *user.Email
	}

	token, err := jwtutil.GenerateTokenWithPhone(user.ID, emailStr, user.Phone, h.jwtSecret, h.jwtExpiry)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to generate JWT", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	response.Success(w, http.StatusCreated, dto.CompleteRegistrationResponse{
		AccessToken: token,
		TokenType:   "Bearer",
		ExpiresIn:   h.jwtExpiry * 3600,
		User: dto.UserDTO{
			ID:            user.ID,
			Email:         user.Email,
			Phone:         user.Phone,
			FullName:      user.FullName,
			DID:           user.DID,
			EmailVerified: user.EmailVerified,
		},
	})
}


// @Summary      Recover Identity
// @Description  Recover identity using phrase, guardian, or QR method
// @Tags         auth
// @Accept       json
// @Produce      json
// @Param        body  body      dto.RecoverRequest  true  "Recovery data"
// @Success      200   {object}  response.SuccessResponse{data=dto.RecoverResponse}
// @Failure      400   {object}  response.ErrorResponse
// @Failure      401   {object}  response.ErrorResponse
// @Failure      422   {object}  response.ValidationErrorResponse
// @Failure      500   {object}  response.ErrorResponse
// @Router       /api/v1/auth/recover [post]
func (h *Handler) Recover(w http.ResponseWriter, r *http.Request) {
	var req dto.RecoverRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if errs := h.validateRequest(&req); errs != nil {
		response.ValidationError(w, errs)
		return
	}

	if req.Method != "phrase" && req.Method != "guardian" && req.Method != "qr" {
		response.Error(w, http.StatusBadRequest, "method must be one of: phrase, guardian, qr")
		return
	}

	if req.Payload == "" {
		response.Error(w, http.StatusBadRequest, "payload is required")
		return
	}

	// Stub: extract DID from payload for phrase method
	var did string
	switch req.Method {
	case "phrase":
		// Parse "did:haraledger:..." from the phrase payload
		did = extractDID(req.Payload)
		if did == "" {
			response.Error(w, http.StatusUnauthorized, "could not extract DID from recovery phrase")
			return
		}
	default:
		// For guardian and qr, treat payload as the DID directly
		did = req.Payload
	}

	user, err := h.userRepo.FindByDID(r.Context(), did)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to find user by DID", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "recovery failed")
		return
	}
	if user == nil {
		response.Error(w, http.StatusUnauthorized, "no account found for the provided recovery data")
		return
	}

	emailStr := ""
	if user.Email != nil {
		emailStr = *user.Email
	}

	token, err := jwtutil.GenerateTokenWithPhone(user.ID, emailStr, user.Phone, h.jwtSecret, h.jwtExpiry)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to generate JWT", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	response.Success(w, http.StatusOK, dto.RecoverResponse{
		AccessToken: token,
		TokenType:   "Bearer",
		ExpiresIn:   h.jwtExpiry * 3600,
		User: dto.UserDTO{
			ID:            user.ID,
			Email:         user.Email,
			Phone:         user.Phone,
			FullName:      user.FullName,
			DID:           user.DID,
			EmailVerified: user.EmailVerified,
		},
	})
}

// VerifyEmail godoc
// @Summary      Verify Email
// @Description  Verify email address using the token from the verification email. Returns JWT on success.
// @Tags         auth
// @Produce      json
// @Param        token  query     string  true  "Email verification token"
// @Success      200    {object}  response.SuccessResponse{data=dto.VerifyEmailResponse}
// @Failure      400    {object}  response.ErrorResponse
// @Failure      401    {object}  response.ErrorResponse
// @Failure      500    {object}  response.ErrorResponse
// @Router       /api/v1/auth/verify-email [get]
func (h *Handler) VerifyEmail(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if token == "" {
		response.Error(w, http.StatusBadRequest, "verification token is required")
		return
	}

	user, err := h.userRepo.FindByEmailVerificationToken(r.Context(), token)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to find user by verification token", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "verification failed")
		return
	}
	if user == nil {
		response.Error(w, http.StatusUnauthorized, "invalid or expired verification token")
		return
	}

	// Check token expiry
	if user.EmailVerificationExpiresAt != nil && time.Now().After(*user.EmailVerificationExpiresAt) {
		response.Error(w, http.StatusUnauthorized, "verification token has expired")
		return
	}

	if user.EmailVerified {
		response.Error(w, http.StatusBadRequest, "email already verified")
		return
	}

	// Mark email as verified
	if err := h.userRepo.MarkEmailVerified(r.Context(), user.ID); err != nil {
		h.logger.ErrorContext(r.Context(), "failed to mark email verified",
			slog.String("user_id", user.ID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "verification failed")
		return
	}

	// Generate JWT — auto-login after verification
	emailStr := ""
	if user.Email != nil {
		emailStr = *user.Email
	}

	jwtToken, err := jwtutil.GenerateTokenWithPhone(user.ID, emailStr, user.Phone, h.jwtSecret, h.jwtExpiry)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to generate JWT after email verification",
			slog.String("user_id", user.ID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "verification succeeded but login failed")
		return
	}

	response.Success(w, http.StatusOK, dto.VerifyEmailResponse{
		AccessToken: jwtToken,
		TokenType:   "Bearer",
		ExpiresIn:   h.jwtExpiry * 3600,
		User: dto.UserDTO{
			ID:            user.ID,
			Email:         user.Email,
			Phone:         user.Phone,
			FullName:      user.FullName,
			DID:           user.DID,
			EmailVerified: true,
		},
	})
}

// RequestOTP godoc
// @Summary      Request OTP (Login)
// @Description  Send a one-time password to a registered and verified email or phone number
// @Tags         auth
// @Accept       json
// @Produce      json
// @Param        body  body      dto.RequestOTPRequest  true  "OTP request"
// @Success      200   {object}  response.SuccessResponse{data=dto.RequestOTPResponse}
// @Failure      400   {object}  response.ErrorResponse
// @Failure      403   {object}  response.ErrorResponse
// @Failure      404   {object}  response.ErrorResponse
// @Failure      422   {object}  response.ValidationErrorResponse
// @Failure      500   {object}  response.ErrorResponse
// @Router       /api/v1/auth/request-otp [post]
func (h *Handler) RequestOTP(w http.ResponseWriter, r *http.Request) {
	var req dto.RequestOTPRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if errs := h.validateRequest(&req); errs != nil {
		response.ValidationError(w, errs)
		return
	}

	if err := validateIdentifierChannel(req.Identifier, req.Channel); err != nil {
		response.ValidationError(w, []string{err.Error()})
		return
	}

	// ── Gate: user must be registered ────────────────────────────────────────
	var (
		user *model.User
		err  error
	)
	if isEmail(req.Identifier) {
		user, err = h.userRepo.FindByEmail(r.Context(), req.Identifier)
	} else {
		user, err = h.userRepo.FindByPhone(r.Context(), req.Identifier)
	}
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to look up user for OTP", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to send OTP")
		return
	}
	if user == nil {
		// Not registered — direct them to register
		response.Error(w, http.StatusNotFound, "no account found with this email or phone. Please register first.")
		return
	}
	if !user.EmailVerified {
		// Registered but email not yet verified
		response.Error(w, http.StatusForbidden, "email not verified. Please check your inbox and verify your account before logging in.")
		return
	}

	const purpose = "login"

	if err := h.otpSvc.SendOTP(r.Context(), req.Identifier, req.Channel, purpose); err != nil {
		h.logger.ErrorContext(r.Context(), "failed to send OTP",
			slog.String("identifier", req.Identifier),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to send OTP")
		return
	}

	response.Success(w, http.StatusOK, dto.RequestOTPResponse{
		Message:   "OTP sent",
		Channel:   req.Channel,
		ExpiresIn: h.otpExpiry * 60,
	})
}

// VerifyOTP godoc
// @Summary      Verify OTP
// @Description  Verify the OTP code and receive a JWT access token.
// @Tags         auth
// @Accept       json
// @Produce      json
// @Param        body  body      dto.VerifyOTPRequest  true  "OTP verification"
// @Success      200   {object}  response.SuccessResponse{data=dto.VerifyOTPResponse}
// @Failure      400   {object}  response.ErrorResponse
// @Failure      401   {object}  response.ErrorResponse
// @Failure      422   {object}  response.ValidationErrorResponse
// @Failure      500   {object}  response.ErrorResponse
// @Router       /api/v1/auth/verify-otp [post]
func (h *Handler) VerifyOTP(w http.ResponseWriter, r *http.Request) {
	var req dto.VerifyOTPRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if errs := h.validateRequest(&req); errs != nil {
		response.ValidationError(w, errs)
		return
	}

	const purpose = "login"

	ok, err := h.otpSvc.VerifyOTP(r.Context(), req.Identifier, purpose, req.Code)
	if err != nil {
		if errors.Is(err, service.ErrOTPInvalid) {
			response.Error(w, http.StatusUnauthorized, "invalid or expired OTP")
			return
		}
		if errors.Is(err, service.ErrOTPMaxAttempts) {
			response.Error(w, http.StatusUnauthorized, "maximum OTP attempts exceeded")
			return
		}
		h.logger.ErrorContext(r.Context(), "OTP verification error",
			slog.String("identifier", req.Identifier),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "OTP verification failed")
		return
	}
	if !ok {
		response.Error(w, http.StatusUnauthorized, "invalid or expired OTP")
		return
	}

	// ── Look up the existing registered user ─────────────────────────────────
	var (
		user      *model.User
		lookupErr error
	)
	if isEmail(req.Identifier) {
		user, lookupErr = h.userRepo.FindByEmail(r.Context(), req.Identifier)
	} else {
		user, lookupErr = h.userRepo.FindByPhone(r.Context(), req.Identifier)
	}
	if lookupErr != nil {
		h.logger.ErrorContext(r.Context(), "failed to find user after OTP verify",
			slog.String("identifier", req.Identifier),
			slog.Any("error", lookupErr),
		)
		response.Error(w, http.StatusInternalServerError, "login failed")
		return
	}
	if user == nil {
		response.Error(w, http.StatusUnauthorized, "account not found")
		return
	}

	emailStr := ""
	if user.Email != nil {
		emailStr = *user.Email
	}

	token, err := jwtutil.GenerateTokenWithPhone(user.ID, emailStr, user.Phone, h.jwtSecret, h.jwtExpiry)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to generate JWT",
			slog.String("user_id", user.ID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	response.Success(w, http.StatusOK, dto.VerifyOTPResponse{
		AccessToken: token,
		TokenType:   "Bearer",
		ExpiresIn:   h.jwtExpiry * 3600,
		User: dto.UserDTO{
			ID:            user.ID,
			Email:         user.Email,
			Phone:         user.Phone,
			FullName:      user.FullName,
			DID:           user.DID,
			EmailVerified: user.EmailVerified,
		},
	})
}

// validateRequest runs go-playground/validator on the given struct and returns
// a slice of human-readable error messages, or nil if validation passes.
func (h *Handler) validateRequest(v interface{}) []string {
	if err := h.validate.Struct(v); err != nil {
		var ve validator.ValidationErrors
		if errors.As(err, &ve) {
			msgs := make([]string, 0, len(ve))
			for _, fe := range ve {
				msgs = append(msgs, fe.Field()+": "+fe.Tag())
			}
			return msgs
		}
		return []string{err.Error()}
	}
	return nil
}

// isEmail returns true if the identifier looks like an email address.
func isEmail(identifier string) bool {
	return strings.Contains(identifier, "@")
}

// validateIdentifierChannel checks that the identifier format matches the declared channel.
func validateIdentifierChannel(identifier, channel string) error {
	switch channel {
	case "email":
		if !strings.Contains(identifier, "@") {
			return errors.New("identifier must be a valid email address for channel 'email'")
		}
	case "phone":
		if strings.Contains(identifier, "@") {
			return errors.New("identifier must be a phone number for channel 'phone'")
		}
		if !strings.HasPrefix(identifier, "+") {
			return errors.New("phone number must start with '+'")
		}
	}
	return nil
}

// generateSecureToken generates a cryptographically secure random hex token.
func generateSecureToken(length int) (string, error) {
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// extractDID parses a "did:haraledger:..." string from a recovery phrase.
func extractDID(phrase string) string {
	words := strings.Fields(phrase)
	for _, w := range words {
		if strings.HasPrefix(w, "did:haraledger:") {
			return w
		}
	}
	// Also try the whole phrase as a DID
	if strings.HasPrefix(strings.TrimSpace(phrase), "did:haraledger:") {
		return strings.TrimSpace(phrase)
	}
	return ""
}

// computeInitialScore computes an initial identity score after registration.
func computeInitialScore(storageProvider string, guardianCount int) int {
	score := 0
	// Storage points
	if storageProvider != "device" {
		score += 10
	}
	// Guardian points: MIN(count * 5, 20)
	gp := guardianCount * 5
	if gp > 20 {
		gp = 20
	}
	score += gp
	if score > 100 {
		score = 100
	}
	return score
}
