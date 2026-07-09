package api

import (
	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
)

// NewRouter wires the WIRI routes onto a Gin engine. authSecret gates the data
// endpoints; empty disables auth. /api/health stays public (container probe).
func NewRouter(h *Handler, authSecret string) *gin.Engine {
	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())

	// CORS is permissive for dev; in production Nginx serves same-origin so this
	// is mostly a no-op, but it keeps `vite dev` against the backend working.
	r.Use(cors.New(cors.Config{
		AllowAllOrigins: true,
		AllowMethods:    []string{"GET", "POST", "OPTIONS"},
		AllowHeaders:    []string{"Content-Type", "Authorization"},
	}))

	api := r.Group("/api")
	api.GET("/health", h.health) // public: used by Docker HEALTHCHECK

	// Everything else requires the shared secret.
	prot := api.Group("")
	prot.Use(AuthMiddleware(authSecret))
	{
		prot.GET("/ips", h.listIPs)
		prot.POST("/ips/:ip/status", h.setStatus)
		prot.POST("/scan/run", h.runScan)
		prot.GET("/export", h.export)
	}
	return r
}
