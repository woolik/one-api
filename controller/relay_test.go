package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/songquanpeng/one-api/common/ctxkey"
	relaymodel "github.com/songquanpeng/one-api/relay/model"
)

func newRelayTestContext(t *testing.T, ctx context.Context) *gin.Context {
	t.Helper()
	gin.SetMode(gin.TestMode)
	contextWithRequest, _ := gin.CreateTestContext(httptest.NewRecorder())
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	contextWithRequest.Request = request.WithContext(ctx)
	return contextWithRequest
}

func TestLEDA96ClientDisconnectDoesNotRetryOrPenalizeChannel(t *testing.T) {
	canceledContext, cancel := context.WithCancel(context.Background())
	cancel()

	cases := []struct {
		name     string
		ctx      context.Context
		relayErr relaymodel.ErrorWithStatusCode
	}{
		{
			name: "request context canceled",
			ctx:  canceledContext,
			relayErr: relaymodel.ErrorWithStatusCode{
				Error: relaymodel.Error{
					Message: "read tcp 127.0.0.1:12345->127.0.0.1:54321: read: connection reset by peer",
					Code:    "do_request_failed",
				},
				StatusCode: http.StatusInternalServerError,
			},
		},
		{
			name: "client write broken pipe",
			ctx:  context.Background(),
			relayErr: relaymodel.ErrorWithStatusCode{
				Error: relaymodel.Error{
					Message: "write tcp 127.0.0.1:54321->127.0.0.1:12345: write: broken pipe",
					Code:    "copy_response_body_failed",
				},
				StatusCode: http.StatusInternalServerError,
			},
		},
		{
			name: "client write closed connection",
			ctx:  context.Background(),
			relayErr: relaymodel.ErrorWithStatusCode{
				Error: relaymodel.Error{
					Message: "write tcp 127.0.0.1:54321->127.0.0.1:12345: use of closed network connection",
					Code:    "write_response_body_failed",
				},
				StatusCode: http.StatusInternalServerError,
			},
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			relayContext := newRelayTestContext(t, testCase.ctx)
			if shouldRetry(relayContext, &testCase.relayErr) {
				t.Fatal("client disconnect must not be retried")
			}
			if processChannelRelayError(testCase.ctx, 1, 1, "test-channel", testCase.relayErr) {
				t.Fatal("client disconnect must not penalize the channel")
			}
		})
	}
}

func TestLEDA96UpstreamAndExistingRetryBehaviorStays(t *testing.T) {
	cases := []struct {
		name      string
		relayErr  relaymodel.ErrorWithStatusCode
		specific  bool
		wantRetry bool
	}{
		{
			name: "upstream 500 retries",
			relayErr: relaymodel.ErrorWithStatusCode{
				Error: relaymodel.Error{
					Message: "upstream unavailable",
					Code:    "do_request_failed",
				},
				StatusCode: http.StatusInternalServerError,
			},
			wantRetry: true,
		},
		{
			name: "upstream 429 retries",
			relayErr: relaymodel.ErrorWithStatusCode{
				Error: relaymodel.Error{
					Message: "rate limited",
					Code:    "rate_limit",
				},
				StatusCode: http.StatusTooManyRequests,
			},
			wantRetry: true,
		},
		{
			name: "upstream 400 does not retry",
			relayErr: relaymodel.ErrorWithStatusCode{
				Error: relaymodel.Error{
					Message: "invalid request",
					Code:    "invalid_request_error",
				},
				StatusCode: http.StatusBadRequest,
			},
			wantRetry: false,
		},
		{
			name: "specific channel does not retry",
			relayErr: relaymodel.ErrorWithStatusCode{
				Error: relaymodel.Error{
					Message: "upstream unavailable",
					Code:    "do_request_failed",
				},
				StatusCode: http.StatusInternalServerError,
			},
			specific:  true,
			wantRetry: false,
		},
		{
			name: "upstream reset is not treated as client disconnect",
			relayErr: relaymodel.ErrorWithStatusCode{
				Error: relaymodel.Error{
					Message: "read tcp 127.0.0.1:12345->127.0.0.1:54321: read: connection reset by peer",
					Code:    "do_request_failed",
				},
				StatusCode: http.StatusInternalServerError,
			},
			wantRetry: true,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			relayContext := newRelayTestContext(t, context.Background())
			if testCase.specific {
				relayContext.Set(ctxkey.SpecificChannelId, 1)
			}
			if got := shouldRetry(relayContext, &testCase.relayErr); got != testCase.wantRetry {
				t.Fatalf("shouldRetry() = %v, want %v", got, testCase.wantRetry)
			}
			if testCase.relayErr.StatusCode >= 500 && !processChannelRelayError(context.Background(), 1, 1, "test-channel", testCase.relayErr) {
				t.Fatal("upstream error must continue to penalize the channel")
			}
		})
	}
}
