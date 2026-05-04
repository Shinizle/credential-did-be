package auth

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"golang.org/x/crypto/bcrypt"

	"github.com/issuer-credential-app/backend/internal/modules/auth/dto"
	"github.com/issuer-credential-app/backend/internal/response"
	"github.com/issuer-credential-app/backend/pkg/jwtutil"
)

// RegisterIssuer handles POST /api/v1/auth/issuer/register
func (h *Handler) RegisterIssuer(w http.ResponseWriter, r *http.Request) {
	h.registerOrg(w, r, "issuer")
}

// RegisterVerifier handles POST /api/v1/auth/verifier/register
func (h *Handler) RegisterVerifier(w http.ResponseWriter, r *http.Request) {
	h.registerOrg(w, r, "verifier")
}

// LoginIssuer handles POST /api/v1/auth/issuer/login
func (h *Handler) LoginIssuer(w http.ResponseWriter, r *http.Request) {
	h.loginOrg(w, r, "issuer")
}

// LoginVerifier handles POST /api/v1/auth/verifier/login
func (h *Handler) LoginVerifier(w http.ResponseWriter, r *http.Request) {
	h.loginOrg(w, r, "verifier")
}

// registerOrg is the shared registration logic for issuer and verifier roles.
func (h *Handler) registerOrg(w http.ResponseWriter, r *http.Request, role string) {
	var req dto.OrgRegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if errs := h.validateRequest(&req); errs != nil {
		response.ValidationError(w, errs)
		return
	}

	// Check if email already registered with this role
	existing, err := h.userRepo.FindByEmailAndRole(r.Context(), req.Email, role)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to check existing org user",
			slog.String("email", req.Email),
			slog.String("role", role),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "registration failed")
		return
	}
	if existing != nil {
		response.Error(w, http.StatusConflict, "email already registered for this role")
		return
	}

	// Hash the password
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to hash password", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "registration failed")
		return
	}

	user, err := h.userRepo.RegisterOrg(r.Context(), req.Email, string(hash), req.OrgName, req.OrgType, role)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to register org user",
			slog.String("email", req.Email),
			slog.String("role", role),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "registration failed")
		return
	}

	token, err := jwtutil.GenerateTokenWithRole(user.ID, req.Email, nil, role, h.jwtSecret, h.jwtExpiry)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to generate JWT", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "registration succeeded but token generation failed")
		return
	}

	response.Success(w, http.StatusCreated, dto.OrgLoginResponse{
		AccessToken: token,
		TokenType:   "Bearer",
		ExpiresIn:   h.jwtExpiry * 3600,
		User: dto.OrgUserDTO{
			ID:      user.ID,
			Email:   user.Email,
			OrgName: user.OrgName,
			OrgDID:  user.OrgDID,
			OrgType: user.OrgType,
			Role:    user.Role,
		},
	})
}

// loginOrg is the shared login logic for issuer and verifier roles.
func (h *Handler) loginOrg(w http.ResponseWriter, r *http.Request, role string) {
	var req dto.OrgLoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if errs := h.validateRequest(&req); errs != nil {
		response.ValidationError(w, errs)
		return
	}

	user, err := h.userRepo.FindByEmailAndRole(r.Context(), req.Email, role)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to find org user",
			slog.String("email", req.Email),
			slog.String("role", role),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "login failed")
		return
	}
	if user == nil {
		response.Error(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	if user.PasswordHash == nil {
		response.Error(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(*user.PasswordHash), []byte(req.Password)); err != nil {
		response.Error(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	emailStr := ""
	if user.Email != nil {
		emailStr = *user.Email
	}

	token, err := jwtutil.GenerateTokenWithRole(user.ID, emailStr, nil, role, h.jwtSecret, h.jwtExpiry)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to generate JWT", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	response.Success(w, http.StatusOK, dto.OrgLoginResponse{
		AccessToken: token,
		TokenType:   "Bearer",
		ExpiresIn:   h.jwtExpiry * 3600,
		User: dto.OrgUserDTO{
			ID:      user.ID,
			Email:   user.Email,
			OrgName: user.OrgName,
			OrgDID:  user.OrgDID,
			OrgType: user.OrgType,
			Role:    user.Role,
		},
	})
}
