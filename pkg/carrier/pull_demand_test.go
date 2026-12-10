package carrier

import "testing"

func TestH2PoolReservesCapacityBeforeRequestAndIgnoresOldCompletions(t *testing.T) {
	c := NewH2Client("192.0.2.1:443", []string{"example.org"}, "chrome", false, nil)
	c.MaxBytesPerConn = 12000
	c.MaxPacketsPerConn = 9
	first, finishFirst := c.reserveRequest(1000, 9000)
	second, finishSecond := c.reserveRequest(1000, 8000)
	if first == second {
		t.Fatal("parallel request reused a pool with insufficient remaining budget")
	}
	finishFirst(1000, 1000)
	if c.bytesOnPool != 9000 {
		t.Fatalf("completion from an old pool changed the live budget: %d", c.bytesOnPool)
	}
	finishSecond(1000, 1000)
	third, finishThird := c.reserveRequest(1000, 1200)
	defer finishThird(1000, 1200)
	if second != third {
		t.Fatal("reconciled request should have left space for a small request")
	}
}
