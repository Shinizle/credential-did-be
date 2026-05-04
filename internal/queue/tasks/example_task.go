package tasks

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/hibiken/asynq"
)

// TypeExampleTask is the task type identifier for the example task.
const TypeExampleTask = "example:task"

// ExampleTaskPayload holds the data for an example task.
type ExampleTaskPayload struct {
	Message string `json:"message"`
}

// NewExampleTask creates a new asynq task with the given payload.
func NewExampleTask(payload ExampleTaskPayload) (*asynq.Task, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshaling example task payload: %w", err)
	}
	return asynq.NewTask(TypeExampleTask, data), nil
}

// HandleExampleTask processes an example task from the queue.
func HandleExampleTask(ctx context.Context, t *asynq.Task) error {
	var payload ExampleTaskPayload
	if err := json.Unmarshal(t.Payload(), &payload); err != nil {
		return fmt.Errorf("unmarshaling example task payload: %w", err)
	}

	// TODO: implement actual task logic here
	fmt.Printf("Processing example task: %s\n", payload.Message)
	return nil
}
