package service

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"github.com/issuer-credential-app/backend/internal/modules/auth/repository"
)

// ErrOTPInvalid is returned when the OTP code does not match or is expired.
var ErrOTPInvalid = errors.New("invalid or expired OTP")

// ErrOTPMaxAttempts is returned when the maximum number of verification attempts has been exceeded.
var ErrOTPMaxAttempts = errors.New("maximum OTP attempts exceeded")

// OTPService handles OTP generation, delivery, and verification.
type OTPService interface {
	GenerateOTP(length int) (string, error)
	SendOTP(ctx context.Context, identifier, channel, purpose string) error
	VerifyOTP(ctx context.Context, identifier, purpose, code string) (bool, error)
}

type otpService struct {
	otpRepo      repository.OTPRepository
	emailSvc     EmailService
	smsSvc       SMSService
	expiryMins   int
	otpLength    int
	maxAttempts  int
	logger       *slog.Logger
}

// NewOTPService creates a new OTPService with the provided dependencies.
func NewOTPService(
	otpRepo repository.OTPRepository,
	emailSvc EmailService,
	smsSvc SMSService,
	expiryMins, otpLength, maxAttempts int,
	logger *slog.Logger,
) OTPService {
	return &otpService{
		otpRepo:     otpRepo,
		emailSvc:    emailSvc,
		smsSvc:      smsSvc,
		expiryMins:  expiryMins,
		otpLength:   otpLength,
		maxAttempts: maxAttempts,
		logger:      logger,
	}
}

// GenerateOTP produces a cryptographically secure numeric OTP of the given length.
func (s *otpService) GenerateOTP(length int) (string, error) {
	max := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(length)), nil)
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return "", fmt.Errorf("generate otp: %w", err)
	}
	// Zero-pad to the requested length.
	return fmt.Sprintf("%0*d", length, n), nil
}

// SendOTP invalidates previous OTPs, creates a new one, and delivers it via the
// appropriate channel (email or SMS).
func (s *otpService) SendOTP(ctx context.Context, identifier, channel, purpose string) error {
	// Invalidate any previous unused OTPs for this identifier+purpose.
	if err := s.otpRepo.InvalidatePrevious(ctx, identifier, purpose); err != nil {
		s.logger.ErrorContext(ctx, "failed to invalidate previous OTPs",
			slog.String("identifier", identifier),
			slog.Any("error", err),
		)
		return fmt.Errorf("send otp: %w", err)
	}

	code, err := s.GenerateOTP(s.otpLength)
	if err != nil {
		return fmt.Errorf("send otp: %w", err)
	}

	expiresAt := time.Now().Add(time.Duration(s.expiryMins) * time.Minute)

	if _, err := s.otpRepo.Create(ctx, identifier, channel, purpose, code, expiresAt); err != nil {
		s.logger.ErrorContext(ctx, "failed to create OTP record",
			slog.String("identifier", identifier),
			slog.Any("error", err),
		)
		return fmt.Errorf("send otp: %w", err)
	}

	switch channel {
	case "email":
		if err := s.emailSvc.SendOTPEmail(ctx, identifier, code, s.expiryMins); err != nil {
			s.logger.ErrorContext(ctx, "failed to send OTP email",
				slog.String("to", identifier),
				slog.Any("error", err),
			)
			return fmt.Errorf("send otp email: %w", err)
		}
	case "phone":
		if err := s.smsSvc.SendOTPSMS(ctx, identifier, code); err != nil {
			s.logger.ErrorContext(ctx, "failed to send OTP SMS",
				slog.String("to", identifier),
				slog.Any("error", err),
			)
			return fmt.Errorf("send otp sms: %w", err)
		}
	default:
		return fmt.Errorf("send otp: unsupported channel %q", channel)
	}

	return nil
}

// VerifyOTP checks the provided code against the latest valid OTP for the identifier.
// It increments the attempt counter on failure and marks the OTP as used on success.
func (s *otpService) VerifyOTP(ctx context.Context, identifier, purpose, code string) (bool, error) {
	otp, err := s.otpRepo.FindLatestValid(ctx, identifier, purpose)
	if err != nil {
		return false, fmt.Errorf("verify otp: %w", err)
	}
	if otp == nil {
		return false, ErrOTPInvalid
	}

	if otp.Attempts >= s.maxAttempts {
		return false, ErrOTPMaxAttempts
	}

	if otp.Code != code {
		if incErr := s.otpRepo.IncrementAttempts(ctx, otp.ID); incErr != nil {
			s.logger.ErrorContext(ctx, "failed to increment OTP attempts",
				slog.String("otp_id", otp.ID),
				slog.Any("error", incErr),
			)
		}
		return false, ErrOTPInvalid
	}

	if err := s.otpRepo.MarkUsed(ctx, otp.ID); err != nil {
		s.logger.ErrorContext(ctx, "failed to mark OTP as used",
			slog.String("otp_id", otp.ID),
			slog.Any("error", err),
		)
		return false, fmt.Errorf("verify otp: %w", err)
	}

	return true, nil
}
