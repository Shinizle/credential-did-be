package service

import (
	"context"
	"fmt"
	"net/smtp"
)

// EmailService defines the interface for sending emails.
type EmailService interface {
	SendOTPEmail(ctx context.Context, to, otp string, expiryMinutes int) error
	SendVerificationEmail(ctx context.Context, to, verifyURL string) error
}

type smtpEmailService struct {
	host     string
	port     int
	from     string
	username string
	password string
}

// NewEmailService creates a new SMTP-backed EmailService.
func NewEmailService(host string, port int, from, username, password string) EmailService {
	return &smtpEmailService{
		host:     host,
		port:     port,
		from:     from,
		username: username,
		password: password,
	}
}

// SendOTPEmail sends a plain-text OTP email to the given address.
func (s *smtpEmailService) SendOTPEmail(_ context.Context, to, otp string, expiryMinutes int) error {
	subject := "Your OTP Code — Issuer Credential App"
	body := fmt.Sprintf(
		"Your one-time password is: %s\n\nThis code expires in %d minutes.\n\nIf you did not request this, please ignore this email.",
		otp, expiryMinutes,
	)
	return s.send(to, subject, body)
}

// SendVerificationEmail sends an email with a verification link.
func (s *smtpEmailService) SendVerificationEmail(_ context.Context, to, verifyURL string) error {
	subject := "Verify your email — Issuer Credential App"
	body := fmt.Sprintf(
		"Welcome to Issuer Credential App!\n\nPlease verify your email address by clicking the link below:\n\n%s\n\nThis link expires in 24 hours.\n\nIf you did not create an account, please ignore this email.",
		verifyURL,
	)
	return s.send(to, subject, body)
}

// send is the internal helper that sends a plain-text email via SMTP.
func (s *smtpEmailService) send(to, subject, body string) error {
	addr := fmt.Sprintf("%s:%d", s.host, s.port)

	msg := []byte(
		"From: " + s.from + "\r\n" +
			"To: " + to + "\r\n" +
			"Subject: " + subject + "\r\n" +
			"Content-Type: text/plain; charset=UTF-8\r\n" +
			"\r\n" +
			body + "\r\n",
	)

	// Use no-auth for MailHog (dev). In production, swap in smtp.PlainAuth.
	var auth smtp.Auth
	if s.username != "" && s.password != "" {
		auth = smtp.PlainAuth("", s.username, s.password, s.host)
	}

	return smtp.SendMail(addr, auth, s.from, []string{to}, msg)
}
