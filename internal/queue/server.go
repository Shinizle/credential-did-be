package queue

import (
	"github.com/hibiken/asynq"
)

// NewAsynqServer creates and returns a new asynq worker server.
// It is configured with a concurrency of 10 workers.
func NewAsynqServer(redisAddr string) *asynq.Server {
	return asynq.NewServer(
		asynq.RedisClientOpt{Addr: redisAddr},
		asynq.Config{
			Concurrency: 10,
		},
	)
}
