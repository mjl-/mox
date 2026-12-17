package queue

import (
	"testing"
)

func TestHookDialControl(t *testing.T) {
	for _, addr := range []string{"169.254.169.254:80", "[fe80::1]:80", "[fd00:ec2::254]:80", "0.0.0.0:80", "[::]:80", "[::ffff:169.254.169.254]:80"} {
		if err := hookDialControl("tcp", addr, nil); err == nil {
			t.Errorf("dial to %s allowed, expected refusal", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:8080", "[::1]:8080", "10.0.0.5:443", "192.168.1.10:80", "93.184.216.34:443", "[2001:db8::1]:443"} {
		if err := hookDialControl("tcp", addr, nil); err != nil {
			t.Errorf("dial to %s refused: %v", addr, err)
		}
	}
}
