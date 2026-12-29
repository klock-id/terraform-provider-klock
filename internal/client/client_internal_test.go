package client

import (
	"testing"
	"time"
)

func TestRetryDelay(t *testing.T) {
	if got := retryDelay(0, "0"); got != 0 {
		t.Fatalf("expected 0 for Retry-After: 0, got %v", got)
	}
	if got := retryDelay(0, "3"); got != 3*time.Second {
		t.Fatalf("expected 3s for Retry-After: 3, got %v", got)
	}
	if got := retryDelay(0, "5"); got != 5*time.Second {
		t.Fatalf("expected 5s for Retry-After: 5, got %v", got)
	}
	// Large int64 value that would overflow time.Duration(seconds)*time.Second.
	if got := retryDelay(0, "9223372036854775807"); got != 5*time.Second {
		t.Fatalf("expected 5s cap without int64 overflow, got %v", got)
	}
	// Overflowing int64 completely (strconv.ErrRange).
	if got := retryDelay(0, "99999999999999999999999999"); got != 5*time.Second {
		t.Fatalf("expected 5s cap on ErrRange, got %v", got)
	}
	// Negative values fall back to exponential backoff.
	if got := retryDelay(0, "-5"); got != 200*time.Millisecond {
		t.Fatalf("expected 200ms fallback for negative Retry-After, got %v", got)
	}
}
