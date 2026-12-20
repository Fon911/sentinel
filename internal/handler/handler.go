package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"net/http"

	"github.com/Fon911/sentinel/internal/service"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

var Pool *pgxpool.Pool
var RDB *redis.Client
var Secret string

type RegisterRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}
type RegisterResponse struct {
	ID int64 `json:"id"`
}
type HealthResponse struct {
	Status string `json:"status"`
}
type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}
type LoginResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

type MeResponse struct {
	ID int64 `json:"id"`
}
type RefreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}
type TwoFAResponse struct {
	Required     bool   `json:"2fa_required"`
	PendingToken string `json:"pending_token"`
}
type VerifyRequest struct {
	Code string `json:"code"`
}

type TwoFALoginRequest struct {
	PendingToken string `json:"pending_token"`
	Code         string `json:"code"`
}

func Me(w http.ResponseWriter, r *http.Request) {
	userID := r.Context().Value(userIDKey).(int64)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(MeResponse{ID: userID})
}

func Setup2FA(w http.ResponseWriter, r *http.Request) {
	userID := r.Context().Value(userIDKey).(int64)
	key, err := service.Setup2FA(r.Context(), Pool, userID)
	if errors.Is(err, service.Err2FAAlreadyEnabled) {
		w.WriteHeader(http.StatusConflict)
		fmt.Fprintln(w, "2FA уже включена")
		return
	}

	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintln(w, "ошибка сервера")
		return
	}
	img, err := key.Image(200, 200)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintln(w, "ошибка сервера")
		return
	}
	w.Header().Set("Content-Type", "image/png")
	png.Encode(w, img)

}

func Verify2FA(w http.ResponseWriter, r *http.Request) {
	userID := r.Context().Value(userIDKey).(int64)
	var req VerifyRequest
	err := json.NewDecoder(r.Body).Decode(&req)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintln(w, "кривой JSON")
		return
	}
	if req.Code == "" {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintln(w, "нужно поле code")
		return
	}
	err = service.Verify2FA(r.Context(), Pool, userID, req.Code)
	if errors.Is(err, service.Err2FANotSetup) {
		w.WriteHeader(http.StatusConflict)
		fmt.Fprintln(w, "2FA не настроена: сначала вызови /auth/2fa/setup")
		return
	}
	if errors.Is(err, service.ErrInvalidCode) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintln(w, "код неверный")
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func TwoFALogin(w http.ResponseWriter, r *http.Request) {
	var req TwoFALoginRequest
	err := json.NewDecoder(r.Body).Decode(&req)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintln(w, "кривой JSON")
		return
	}
	if req.Code == "" || req.PendingToken == "" {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintln(w, "нужно поле code или PendingToken")
		return
	}
	access, refresh, err := service.Complete2FA(r.Context(), Pool, RDB, req.PendingToken, req.Code, Secret)
	if errors.Is(err, service.ErrInvalidToken) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintln(w, "номерок невалиден или протух")
		return
	}
	if errors.Is(err, service.ErrInvalidCode) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintln(w, "код неверный")
		return
	}
	if errors.Is(err, service.ErrTooManyAttempts) {
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprintln(w, "слишком много попыток, подожди 15 минут")
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(LoginResponse{AccessToken: access, RefreshToken: refresh})
}

func Health(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	json.NewEncoder(w).Encode(HealthResponse{Status: "ok"})
}

func Register(w http.ResponseWriter, r *http.Request) {
	var req RegisterRequest
	err := json.NewDecoder(r.Body).Decode(&req)

	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintln(w, "кривой JSON")
		return
	}
	if req.Email == "" || req.Password == "" {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintln(w, "нужно поле Email или Password")
		return
	}

	id, err := service.Register(r.Context(), Pool, req.Email, req.Password)
	if errors.Is(err, service.ErrBadEmail) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintln(w, "емейл пустой или длиннее 254")
		return
	}
	if errors.Is(err, service.ErrWeakPassword) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintln(w, "пароль короче 8")
		return

	}
	if errors.Is(err, service.ErrEmailTaken) {
		w.WriteHeader(http.StatusConflict)
		fmt.Fprintln(w, "емейл занят")
		return

	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintln(w, "не смог сохранить")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(RegisterResponse{ID: id})
}

func Login(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest
	err := json.NewDecoder(r.Body).Decode(&req)

	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintln(w, "кривой JSON")
		return
	}
	if req.Email == "" || req.Password == "" {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintln(w, "нужно поле Email или Password")
		return
	}
	access, refresh, pending, err := service.Login(r.Context(), Pool, RDB, req.Email, req.Password, Secret)
	if pending != "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(TwoFAResponse{Required: true, PendingToken: pending})
		return
	}
	if errors.Is(err, service.ErrTooManyAttempts) {
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprintln(w, "слишком много попыток, подожди 15 минут")
		return
	}
	if errors.Is(err, service.ErrInvalidCredentials) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintln(w, "неверный пароль или email")
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintln(w, "ошибка сервера")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(LoginResponse{AccessToken: access, RefreshToken: refresh})

}

func Refresh(w http.ResponseWriter, r *http.Request) {
	var req RefreshRequest
	err := json.NewDecoder(r.Body).Decode(&req)

	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintln(w, "кривой JSON")
		return
	}
	if req.RefreshToken == "" {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintln(w, "нужно поле refresh-токен")
		return
	}
	access, refresh, err := service.Refresh(r.Context(), RDB, req.RefreshToken, Secret)
	if errors.Is(err, service.ErrInvalidToken) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintln(w, "невалидный refresh-токен")
		return
	}
	if errors.Is(err, service.ErrTokenReused) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintln(w, "сессии отозваны, войдите заново")
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintln(w, "ошибка сервера")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(LoginResponse{AccessToken: access, RefreshToken: refresh})

}

func Logout(w http.ResponseWriter, r *http.Request) {
	var req RefreshRequest
	err := json.NewDecoder(r.Body).Decode(&req)

	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintln(w, "кривой JSON")
		return
	}
	if req.RefreshToken == "" {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintln(w, "нужно поле refresh-токен")
		return
	}
	err = service.Logout(r.Context(), RDB, req.RefreshToken, Secret)
	if errors.Is(err, service.ErrInvalidToken) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintln(w, "невалидный refresh-токен")
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
