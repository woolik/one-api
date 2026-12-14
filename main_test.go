package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/songquanpeng/one-api/common"
	"github.com/songquanpeng/one-api/common/config"
	"github.com/songquanpeng/one-api/middleware"
)

func newTrustedProxyServer(test *testing.T) *gin.Engine {
	test.Helper()
	gin.SetMode(gin.TestMode)
	server := gin.New()
	if err := setTrustedProxies(server); err != nil {
		test.Fatalf("set trusted proxies: %v", err)
	}
	return server
}

func TestLEDA60UntrustedXFFCannotBypassCriticalRateLimit(test *testing.T) {
	originalDebugEnabled := config.DebugEnabled
	originalRedisEnabled := common.RedisEnabled
	originalCriticalRateLimitNum := config.CriticalRateLimitNum
	originalCriticalRateLimitDuration := config.CriticalRateLimitDuration
	config.DebugEnabled = false
	common.RedisEnabled = false
	config.CriticalRateLimitNum = 2
	config.CriticalRateLimitDuration = 20 * 60
	test.Cleanup(func() {
		config.DebugEnabled = originalDebugEnabled
		common.RedisEnabled = originalRedisEnabled
		config.CriticalRateLimitNum = originalCriticalRateLimitNum
		config.CriticalRateLimitDuration = originalCriticalRateLimitDuration
	})

	server := newTrustedProxyServer(test)
	server.POST("/api/user/login", middleware.CriticalRateLimit(), func(context *gin.Context) {
		context.String(http.StatusOK, context.ClientIP())
	})

	forwardedIPs := []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"}
	for index, forwardedIP := range forwardedIPs {
		request := httptest.NewRequest(http.MethodPost, "/api/user/login", nil)
		request.RemoteAddr = "198.51.100.254:49152"
		request.Header.Set("X-Forwarded-For", forwardedIP)
		responseRecorder := httptest.NewRecorder()
		server.ServeHTTP(responseRecorder, request)

		expectedStatus := http.StatusOK
		if index == len(forwardedIPs)-1 {
			expectedStatus = http.StatusTooManyRequests
		}
		if responseRecorder.Code != expectedStatus {
			test.Fatalf("request %d: status = %d, want %d; body = %q", index+1, responseRecorder.Code, expectedStatus, responseRecorder.Body.String())
		}
		if expectedStatus == http.StatusOK && responseRecorder.Body.String() != "198.51.100.254" {
			test.Fatalf("request %d: client IP = %q, want 198.51.100.254", index+1, responseRecorder.Body.String())
		}
	}
}

func TestLEDA60MappedLoopbackTrustedProxyParsesRightmostUntrustedClientIP(test *testing.T) {
	server := newTrustedProxyServer(test)
	server.GET("/client-ip", func(context *gin.Context) {
		context.String(http.StatusOK, context.ClientIP())
	})

	request := httptest.NewRequest(http.MethodGet, "/client-ip", nil)
	request.RemoteAddr = "[::ffff:127.0.0.1]:49153"
	request.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.10")
	responseRecorder := httptest.NewRecorder()
	server.ServeHTTP(responseRecorder, request)

	if responseRecorder.Code != http.StatusOK {
		test.Fatalf("status = %d, want %d; body = %q", responseRecorder.Code, http.StatusOK, responseRecorder.Body.String())
	}
	if responseRecorder.Body.String() != "203.0.113.10" {
		test.Fatalf("client IP = %q, want 203.0.113.10", responseRecorder.Body.String())
	}
}

func TestLEDA60TrustedProxyWithoutXFFRemainsUsable(test *testing.T) {
	server := newTrustedProxyServer(test)
	server.GET("/client-ip", func(context *gin.Context) {
		context.String(http.StatusOK, context.ClientIP())
	})

	request := httptest.NewRequest(http.MethodGet, "/client-ip", nil)
	request.RemoteAddr = "[::ffff:127.0.0.1]:49154"
	responseRecorder := httptest.NewRecorder()
	server.ServeHTTP(responseRecorder, request)

	if responseRecorder.Code != http.StatusOK {
		test.Fatalf("status = %d, want %d; body = %q", responseRecorder.Code, http.StatusOK, responseRecorder.Body.String())
	}
}
