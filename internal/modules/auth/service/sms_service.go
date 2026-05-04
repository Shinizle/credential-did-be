package service

import (
	"context"
	"log/slog"
)

// SMSService defines the interface for sending SMS messages.
type SMSService interface {
	SendOTPSMS(ctx context.Context, to, otp string) error
}

// stubSMSService is a no-op SMS service that logs the OTP for development.
type stubSMSService struct{}

// NewSMSService returns an SMSService based on the configured provider.
// Currently only "stub" is supported; Twilio can be wired in later.
func NewSMSService(provider string) SMSService {
	switch provider {
	default:
		return &stubSMSService{}
	}
}

// SendOTPSMS logs the OTP to stdout so it is visible during development.
func (s *stubSMSService) SendOTPSMS(ctx context.Context, to, otp string) error {
	slog.InfoContext(ctx, "stub SMS: OTP code",
		slog.String("to", to),
		slog.String("otp", otp),
	)
	return nil
}
