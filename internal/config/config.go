package config

// Config holds all application configuration loaded from environment variables.
type Config struct {
	AppName string `env:"APP_NAME" envDefault:"issuer-credential-app"`
	AppEnv  string `env:"APP_ENV" envDefault:"development"`
	AppPort string `env:"APP_PORT" envDefault:"8080"`

	// PostgreSQL
	PostgresDSN string `env:"POSTGRES_DSN,required"`

	// MongoDB
	MongoURI string `env:"MONGO_URI,required"`
	MongoDB  string `env:"MONGO_DB,required"`

	// Redis (for asynq)
	RedisAddr string `env:"REDIS_ADDR" envDefault:"localhost:6379"`

	// JWT
	JWTSecret string `env:"JWT_SECRET,required"`
	JWTExpiry int    `env:"JWT_EXPIRY_HOURS" envDefault:"24"`

	// OTP
	OTPExpiry     int `env:"OTP_EXPIRY_MINUTES" envDefault:"5"`
	OTPLength     int `env:"OTP_LENGTH" envDefault:"6"`
	MaxOTPAttempts int `env:"MAX_OTP_ATTEMPTS" envDefault:"3"`

	// SMTP (MailHog in dev)
	SMTPHost     string `env:"SMTP_HOST" envDefault:"localhost"`
	SMTPPort     int    `env:"SMTP_PORT" envDefault:"1025"`
	SMTPFrom     string `env:"SMTP_FROM" envDefault:"noreply@issuer-credential-app.local"`
	SMTPUser     string `env:"SMTP_USER"`
	SMTPPassword string `env:"SMTP_PASSWORD"`

	// SMS (stub for now, Twilio-compatible)
	SMSProvider string `env:"SMS_PROVIDER" envDefault:"stub"`

	// CORS
	CORSAllowedOrigins string `env:"CORS_ALLOWED_ORIGINS" envDefault:"http://localhost:5173"`

	// App public URL (used for email verification links)
	AppURL string `env:"APP_URL" envDefault:"http://localhost:5173"`
}
