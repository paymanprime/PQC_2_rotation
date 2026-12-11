package limit

import (
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	now := time.Unix(0, 0)
	l := New(6, 3, 2) // 6 per minute = one every 10 s, burst 3
	l.Now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if ok, _ := l.Allow("a"); !ok {
			t.Fatalf("request %d refused inside burst", i)
		}
	}
	ok, wait := l.Allow("a")
	if ok || wait != 10*time.Second {
		t.Fatalf("4th request: ok %v wait %v", ok, wait)
	}
	now = now.Add(10 * time.Second)
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("token not refilled after 10 s")
	}
	l.Allow("b")
	l.Allow("c") // exceeds MaxKeys: no bucket is idle, so memory is reset
	if len(l.m) > 2 {
		t.Fatalf("%d keys kept, max 2", len(l.m))
	}
}
