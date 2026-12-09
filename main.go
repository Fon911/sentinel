package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/Fon911/sentinel/internal/handler"
	"github.com/Fon911/sentinel/internal/storage"
	"github.com/go-chi/chi/v5"
	"github.com/redis/go-redis/v9"
)

func main() {
	rt := chi.NewRouter()
	rt.Use(handler.Guard)
	rt.Post("/auth/register", handler.Register)
	rt.Get("/health", handler.Health)
	rt.Group(func(r chi.Router) {
		r.Use(handler.AuthMiddleware)
		r.Get("/me", handler.Me)
		r.Post("/auth/2fa/setup", handler.Setup2FA)
		r.Post("/auth/2fa/verify", handler.Verify2FA)
	})
	rt.Post("/auth/2fa/login", handler.TwoFALogin)
	rt.Post("/auth/refresh", handler.Refresh)
	rt.Post("/auth/logout", handler.Logout)
	rt.Post("/auth/login", handler.Login)

	secret := os.Getenv("JWT_SECRET")

	if len(secret) < 32 {
		fmt.Println("JWT_SECRET не задан или короче 32 символов (сгенерируй: openssl rand -base64 48)")
		os.Exit(1)
	}

	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		fmt.Println("DATABASE_URL не задан")
		os.Exit(1)
	}
	pool, err := storage.NewPool(context.Background(), dsn)

	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	handler.Pool = pool
	defer pool.Close()
	fmt.Println("база подключена")
	addr := os.Getenv("REDIS_ADDR")
	if addr == "" {
		addr = "localhost:6379"
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	if err := rdb.Ping(context.Background()).Err(); err != nil {
		fmt.Println("редис недоступен:", err)
		os.Exit(1)
	}
	handler.RDB = rdb

	handler.Secret = secret
	srv := &http.Server{
		Addr:              ":8000",
		Handler:           rt,
		ReadHeaderTimeout: 5 * time.Second,  // заголовки — максимум 5 с
		ReadTimeout:       10 * time.Second, // весь запрос — 10 с
		WriteTimeout:      10 * time.Second, // ответ — 10 с
		IdleTimeout:       60 * time.Second, // простой между запросами — 60 с
	}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

}
