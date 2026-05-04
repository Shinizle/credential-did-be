package swagger

import "net/http"

// RegisterRoutes mounts the Swagger UI and spec endpoints onto the provided mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/docs/swagger.json", h.ServeSpec)
	mux.HandleFunc("GET /api/v1/docs", h.ServeUI)
}
