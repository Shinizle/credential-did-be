package queue

import (
	"github.com/hibiken/asynq"
)

// NewAsynqClient creates and returns a new asynq client connected to Redis.
func NewAsynqClient(redisAddr string) *asynq.Client {
	return asynq.NewClient(asynq.RedisClientOpt{Addr: redisAddr})
}
