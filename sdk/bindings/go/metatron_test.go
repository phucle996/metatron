package metatron

import "testing"

func TestConnectError(t *testing.T) {
	cli, err := Connect("127.0.0.1:1")
	if err == nil {
		cli.Close()
		t.Fatal("expected connect error on closed port")
	}
}
